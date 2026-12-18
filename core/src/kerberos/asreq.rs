// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The AS-REQ and its answer (RFC 4120, `DEFINITIONS EXPLICIT TAGS`).
use crate::authority::{Elicit, Permit};
use crate::core::Gate;
use crate::policy::Technique;
use crate::sendlog::PacketKind;
use std::net::IpAddr;
use std::time::Duration;
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UdpSocket},
};

/// What the KDC's answer means for one principal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The KDC returned an AS-REP without pre-authentication: the account is roastable.
    Roastable,
    /// The account exists and requires pre-authentication.
    PreauthRequired,
    /// The KDC does not know the principal.
    UnknownPrincipal,
    /// Another `KRB-ERROR` code.
    Error(u32),
    /// No answer, or an answer this build cannot read.
    Inconclusive(String),
}

impl Verdict {
    /// True when the answer tells us something about the principal.
    pub fn is_conclusive(&self) -> bool {
        !matches!(self, Self::Inconclusive(_))
    }
    /// True for the finding that matters.
    pub fn is_roastable(&self) -> bool {
        matches!(self, Self::Roastable)
    }
    /// A sentence for the report.
    pub fn describe(&self) -> String {
        match self {
            Self::Roastable => {
                "AS-REP returned without pre-authentication: the account is roastable (no hash captured)"
                    .into()
            }
            Self::PreauthRequired => "pre-authentication required: the account exists".into(),
            Self::UnknownPrincipal => "no such principal".into(),
            Self::Error(code) => format!("the KDC answered error {code}{}", error_name(*code)),
            Self::Inconclusive(reason) => format!("no usable answer: {reason}"),
        }
    }
}

/// The named KRB-ERROR codes this build reports.
pub fn error_name(code: u32) -> &'static str {
    match code {
        6 => " (client principal unknown)",
        7 => " (server principal unknown)",
        12 => " (policy rejects the request)",
        23 => " (principal expired)",
        24 => " (key expired)",
        25 => " (pre-authentication required)",
        52 => " (response too big for UDP; retry over TCP)",
        60 => " (clock skew)",
        _ => "",
    }
}

/// Builds one `AS-REQ` for `principal` in `realm`, with no pre-authentication data.
pub fn as_req(principal: &str, realm: &str, nonce: u32, now_unix: u64) -> Vec<u8> {
    // The request body, in the RFC's field order. Each field is context-constructed (explicit
    // tagging), which is what `DEFINITIONS EXPLICIT TAGS` means in RFC 4120.
    let body: Vec<Vec<u8>> = vec![
        // kdc-options: forwardable + renewable + canonicalize, the flags every client sets.
        tlv(0xa0, &bit_string(&[0x40, 0x80, 0x00, 0x00])),
        // cname: the candidate account.
        tlv(0xa1, &principal_name(1, &[principal])),
        // realm: upper-case, as a GeneralString.
        tlv(0xa2, &general_string(&realm.to_uppercase())),
        // sname: krbtgt/REALM.
        tlv(0xa3, &principal_name(2, &["krbtgt", &realm.to_uppercase()])),
        // till: an hour from now is enough; the KDC only needs a plausible lifetime.
        tlv(0xa5, &generalized_time(now_unix + 3600)),
        // nonce.
        tlv(0xa7, &integer(i64::from(nonce))),
        // etype: AES-256, AES-128 and RC4, so a KDC with any of them can answer.
        tlv(0xa8, &sequence(&[integer(18), integer(17), integer(23)])),
    ];
    let kdc_req: Vec<Vec<u8>> = vec![
        tlv(0xa1, &integer(5)),      // pvno
        tlv(0xa2, &integer(10)),     // msg-type: AS-REQ
        tlv(0xa4, &sequence(&body)), // req-body
    ];
    // [APPLICATION 10] { SEQUENCE { ... } }.
    tlv(0x6a, &sequence(&kdc_req))
}

/// Reads an AS-REP or KRB-ERROR and says what it means.
pub fn classify(answer: &[u8]) -> Verdict {
    let Some((tag, content, _)) = read(answer, 0) else {
        return Verdict::Inconclusive("the answer is not DER".into());
    };
    match tag {
        // AS-REP: a ticket came back without pre-authentication. The encrypted part is never read.
        0x6b => {
            if as_rep_encrypted_part(content) {
                Verdict::Roastable
            } else {
                Verdict::Inconclusive(
                    "the AS-REP is truncated or carries no complete encrypted part".into(),
                )
            }
        }
        // KRB-ERROR.
        0x7e => {
            let Some((inner_tag, inner, _)) = read(content, 0) else {
                return Verdict::Inconclusive("the error is not a SEQUENCE".into());
            };
            if inner_tag != 0x30 {
                return Verdict::Inconclusive("the error is not a SEQUENCE".into());
            }
            match error_code(inner) {
                Some(25) => Verdict::PreauthRequired,
                Some(6) => Verdict::UnknownPrincipal,
                Some(code) => Verdict::Error(code),
                None => Verdict::Inconclusive("the error carries no code".into()),
            }
        }
        other => Verdict::Inconclusive(format!("unexpected application tag 0x{other:02x}")),
    }
}

/// True when an AS-REP body is a SEQUENCE with a complete `[6] enc-part` SEQUENCE.
///
/// `AS-REP ::= [APPLICATION 11] SEQUENCE { pvno, msg-type, crealm, cname, ticket, enc-part }`, and
/// `enc-part` is `[6] EncryptedData` — an explicit `[6]` wrapper around a SEQUENCE. A truncated or
/// garbage application tag must not be reported as a roastable account just because its outer byte
/// is 0x6b.
fn as_rep_encrypted_part(content: &[u8]) -> bool {
    let Some((tag, body, _)) = read(content, 0) else {
        return false;
    };
    if tag != 0x30 {
        return false;
    }
    let mut at = 0;
    while let Some((field, value, next)) = read(body, at) {
        if field == 0xa6 {
            // `[6]` is explicitly tagged: its content must be the EncryptedData SEQUENCE.
            return matches!(read(value, 0), Some((0x30, _, _)));
        }
        if next == 0 {
            break;
        }
        at = next;
    }
    false
}

/// Finds the `[6] error-code` inside a KRB-ERROR body.
fn error_code(body: &[u8]) -> Option<u32> {
    let mut at = 0;
    while let Some((tag, content, next)) = read(body, at) {
        if tag == 0xa6
            && let Some((inner, value, _)) = read(content, 0)
            && inner == 0x02
        {
            return int_value(value);
        }
        if next == 0 {
            break;
        }
        at = next;
    }
    None
}

/// Sends one AS-REQ to `kdc` and returns the verdict for `principal`.
///
/// UDP first (what a real client does), TCP when the KDC says the answer is too big or nothing
/// arrives and the operator asked for the fallback.
pub async fn exchange_asreq(
    kdc: std::net::SocketAddr,
    realm: &str,
    principal: &str,
    limit: Duration,
    gate: &Gate,
    permit: &Permit<'_, Elicit>,
) -> Verdict {
    let _ = permit.technique();
    gate.note(
        PacketKind::AuthBind,
        format!("Kerberos AS-REQ without pre-authentication as {principal}"),
    );
    let Some(nonce) = random_u32() else {
        return Verdict::Inconclusive("the system random source is unavailable".to_string());
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let request = as_req(principal, realm, nonce, now);
    // UDP: port 88.
    let udp = match udp_exchange(kdc, &request, limit, permit).await {
        Ok(answer) => classify(&answer),
        Err(e) => Verdict::Inconclusive(e),
    };
    match &udp {
        // The KDC said the answer does not fit in UDP; ask again over TCP.
        Verdict::Error(52) => tcp_exchange(kdc, &request, limit, gate, permit)
            .await
            .map(|answer| classify(&answer))
            .unwrap_or_else(Verdict::Inconclusive),
        _ => udp,
    }
}

/// The answer bytes, when the caller asked to keep them.
///
/// `capture` is the D6 switch: when it is false the raw answer is dropped as soon as it has been
/// classified, so the default path cannot leak a blob into a buffer someone later prints.
pub async fn exchange_asreq_capture(
    kdc: std::net::SocketAddr,
    realm: &str,
    principal: &str,
    limit: Duration,
    gate: &Gate,
    permit: &Permit<'_, Elicit>,
    capture: bool,
) -> (Verdict, Option<Vec<u8>>) {
    let _ = permit.technique();
    gate.note(
        PacketKind::AuthBind,
        format!("Kerberos AS-REQ without pre-authentication as {principal}"),
    );
    let Some(nonce) = random_u32() else {
        return (
            Verdict::Inconclusive("the system random source is unavailable".to_string()),
            None,
        );
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let request = as_req(principal, realm, nonce, now);
    let answer = match udp_exchange(kdc, &request, limit, permit).await {
        Ok(bytes) => bytes,
        Err(e) => return (Verdict::Inconclusive(e), None),
    };
    let verdict = classify(&answer);
    if matches!(verdict, Verdict::Error(52)) {
        return match tcp_exchange(kdc, &request, limit, gate, permit).await {
            Ok(answer) => {
                let verdict = classify(&answer);
                let kept = keep(verdict.is_roastable(), capture, answer);
                (verdict, kept)
            }
            Err(e) => (Verdict::Inconclusive(e), None),
        };
    }
    let kept = keep(verdict.is_roastable(), capture, answer);
    (verdict, kept)
}

fn keep(roastable: bool, capture: bool, answer: Vec<u8>) -> Option<Vec<u8>> {
    (roastable && capture).then_some(answer)
}

async fn udp_exchange(
    kdc: std::net::SocketAddr,
    request: &[u8],
    limit: Duration,
    permit: &Permit<'_, Elicit>,
) -> Result<Vec<u8>, String> {
    let socket = UdpSocket::bind((IpAddr::from([0u8; 4]), 0))
        .await
        .map_err(|e| format!("binding a UDP socket failed: {e}"))?;
    socket
        .connect(kdc)
        .await
        .map_err(|e| format!("connecting to {kdc}: {e}"))?;
    // The datagram goes through the same permit/wire path as every other send.
    crate::wire::udp_send_async(&socket, request, permit)
        .await
        .map_err(|e| format!("sending the AS-REQ failed: {e}"))?;
    let mut buffer = vec![0u8; 4096];
    match tokio::time::timeout(limit, socket.recv(&mut buffer)).await {
        Err(_) => Err("the KDC did not answer over UDP".into()),
        Ok(Err(e)) => Err(format!("receiving the answer failed: {e}")),
        Ok(Ok(n)) => {
            buffer.truncate(n);
            Ok(buffer)
        }
    }
}

async fn tcp_exchange(
    kdc: std::net::SocketAddr,
    request: &[u8],
    limit: Duration,
    gate: &Gate,
    permit: &Permit<'_, Elicit>,
) -> Result<Vec<u8>, String> {
    let address = kdc.to_string();
    let mut stream = match gate.route() {
        None => match tokio::time::timeout(limit, TcpStream::connect(address.as_str())).await {
            Err(_) => return Err(format!("connecting to {address} timed out")),
            Ok(Err(e)) => return Err(format!("connecting to {address}: {e}")),
            Ok(Ok(stream)) => stream,
        },
        Some(route) => {
            let traverse = gate
                .authorize::<crate::authority::Traverse>(Technique::SocksPivot)
                .map_err(|d| d.explain())?;
            crate::transport::dial(route, &address, limit, &traverse).await?
        }
    };
    let mut framed = (request.len() as u32).to_be_bytes().to_vec();
    framed.extend_from_slice(request);
    crate::wire::write_all(&mut stream, &framed, permit)
        .await
        .map_err(|e| format!("sending the AS-REQ failed: {e}"))?;
    let mut length = [0u8; 4];
    tokio::time::timeout(limit, stream.read_exact(&mut length))
        .await
        .map_err(|_| "the KDC did not answer over TCP".to_string())?
        .map_err(|e| format!("reading the answer length failed: {e}"))?;
    let len = u32::from_be_bytes(length) as usize;
    if len == 0 || len > 1 << 20 {
        return Err(format!("the KDC announced an impossible length ({len})"));
    }
    let mut answer = vec![0u8; len];
    tokio::time::timeout(limit, stream.read_exact(&mut answer))
        .await
        .map_err(|_| "the KDC did not finish its answer".to_string())?
        .map_err(|e| format!("reading the answer failed: {e}"))?;
    Ok(answer)
}

fn random_u32() -> Option<u32> {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 4];
    ring::rand::SystemRandom::new().fill(&mut bytes).ok()?;
    Some(u32::from_le_bytes(bytes))
}

// ---- DER (EXPLICIT TAGS, as RFC 4120 defines) ------------------------------------------------

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    push_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes: Vec<u8> = len
        .to_be_bytes()
        .into_iter()
        .skip_while(|b| *b == 0)
        .collect();
    out.push(0x80 | bytes.len() as u8);
    out.extend_from_slice(&bytes);
}

fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for part in parts {
        content.extend_from_slice(part);
    }
    tlv(0x30, &content)
}

/// A positive INTEGER in two's complement minimal form.
fn integer(value: i64) -> Vec<u8> {
    let mut bytes = value.to_be_bytes().to_vec();
    while bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
        bytes.remove(0);
    }
    tlv(0x02, &bytes)
}

fn general_string(text: &str) -> Vec<u8> {
    tlv(0x1b, text.as_bytes())
}

/// `KerberosTime`: `YYYYMMDDHHMMSSZ`.
fn generalized_time(unix: u64) -> Vec<u8> {
    tlv(0x18, kerberos_time(unix).as_bytes())
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = vec![0u8]; // no unused bits
    content.extend_from_slice(bytes);
    tlv(0x03, &content)
}

fn principal_name(kind: i64, names: &[&str]) -> Vec<u8> {
    let mut strings = Vec::new();
    for name in names {
        strings.push(general_string(name));
    }
    sequence(&[tlv(0xa0, &integer(kind)), tlv(0xa1, &sequence(&strings))])
}

/// Formats a Unix timestamp as the `YYYYMMDDHHMMSSZ` a KDC expects.
pub fn kerberos_time(unix: u64) -> String {
    // Days since the epoch to a civil date (Howard Hinnant's algorithm, no dependency needed).
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}{m:02}{d:02}{hour:02}{minute:02}{second:02}Z")
}

/// Reads one TLV at `at`: `(tag, content, next)`.
fn read(data: &[u8], at: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *data.get(at)?;
    let (len, len_len) = read_len(data.get(at + 1..)?)?;
    let start = at + 1 + len_len;
    let end = start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, &data[start..end], end))
}

fn read_len(data: &[u8]) -> Option<(usize, usize)> {
    let first = *data.first()?;
    if first & 0x80 == 0 {
        return Some((usize::from(first), 1));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 || data.len() < 1 + count {
        return None;
    }
    let mut len = 0usize;
    for b in &data[1..=count] {
        len = (len << 8) | usize::from(*b);
    }
    Some((len, 1 + count))
}

fn int_value(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }
    let mut value = 0u32;
    for b in bytes {
        value = (value << 8) | u32::from(*b);
    }
    Some(value)
}

/// The realm and principal a request names, for the tests and any future PKINIT work.
///
/// The encoding order is cname, realm, sname, so the first GeneralString is the principal and the
/// second is the realm.
pub fn describe_request(request: &[u8]) -> Option<(String, String)> {
    let mut strings = vec![];
    collect_strings(request, &mut strings);
    Some((strings.get(1)?.clone(), strings.first()?.clone()))
}

/// The top-level TLVs of a value, for the tests.
#[cfg(test)]
fn walk(data: &[u8]) -> Vec<(u8, &[u8], usize)> {
    let mut out = vec![];
    let mut at = 0;
    while let Some((tag, content, next)) = read(data, at) {
        out.push((tag, content, next));
        if next == 0 {
            break;
        }
        at = next;
    }
    out
}

fn collect_strings(data: &[u8], out: &mut Vec<String>) {
    let mut at = 0;
    while let Some((tag, content, next)) = read(data, at) {
        if tag == 0x1b {
            out.push(String::from_utf8_lossy(content).to_string());
        } else if tag & 0x20 != 0 {
            // A constructed value: recurse so a wrapper never hides a name.
            collect_strings(content, out);
        }
        if next == 0 {
            break;
        }
        at = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{Cx, Lease};
    use tokio::net::UdpSocket;

    #[test]
    fn the_time_format_is_the_one_kerberos_uses() {
        assert_eq!(kerberos_time(0), "19700101000000Z");
        // 2023-11-14T22:13:20Z
        assert_eq!(kerberos_time(1_700_000_000), "20231114221320Z");
        // A leap day.
        assert_eq!(kerberos_time(1_709_164_800), "20240229000000Z");
    }

    #[test]
    fn an_as_req_is_explicitly_tagged_and_carries_the_principal() {
        let request = as_req("alice", "corp.local", 1234, 1_700_000_000);
        // [APPLICATION 10] { SEQUENCE { ... } }
        assert_eq!(request[0], 0x6a);
        let (tag, content, _) = read(&request, 0).unwrap();
        assert_eq!(tag, 0x6a);
        let (inner, body, _) = read(content, 0).unwrap();
        assert_eq!(inner, 0x30, "the application tag wraps a SEQUENCE");
        // Walk the body: pvno, msg-type, req-body, all context-constructed.
        let fields = walk(body);
        let tags: Vec<u8> = fields.iter().map(|(t, _, _)| *t).collect();
        assert_eq!(tags, vec![0xa1, 0xa2, 0xa4], "{tags:?}");
        // Explicit tagging: [1] wraps an INTEGER rather than replacing it.
        let (inner_tag, inner_value, _) = read(fields[0].1, 0).unwrap();
        assert_eq!(inner_tag, 0x02);
        assert_eq!(int_value(inner_value), Some(5), "pvno is 5");
        // The realm appears upper-cased and the principal appears once.
        let (realm, principal) = describe_request(&request).unwrap();
        assert_eq!(realm, "CORP.LOCAL");
        assert_eq!(principal, "alice");
        assert!(String::from_utf8_lossy(&request).contains("krbtgt"));
        // `till` is an hour after `now`.
        assert!(String::from_utf8_lossy(&request).contains("20231114231320Z"));
    }

    #[test]
    fn a_long_principal_uses_the_long_form_of_the_length() {
        let long = "a".repeat(200);
        let request = as_req(&long, "CORP.LOCAL", 1, 1_700_000_000);
        // The outer length must be in the long form (two bytes here).
        assert_eq!(request[1] & 0x80, 0x80);
        assert!(String::from_utf8_lossy(&request).contains(&long));
    }

    #[test]
    fn answers_are_classified_by_what_they_are() {
        // A structurally valid AS-REP: [APPLICATION 11] { SEQUENCE { ... [6] EncryptedData } }.
        let as_rep = as_rep();
        assert_eq!(classify(&as_rep), Verdict::Roastable);
        assert!(classify(&as_rep).is_roastable());
        // KRB-ERROR with code 25.
        let preauth = krb_error(25);
        assert_eq!(classify(&preauth), Verdict::PreauthRequired);
        assert!(classify(&preauth).describe().contains("account exists"));
        // KRB-ERROR with code 6.
        assert_eq!(classify(&krb_error(6)), Verdict::UnknownPrincipal);
        // KRB-ERROR with another code.
        assert_eq!(classify(&krb_error(12)), Verdict::Error(12));
        assert!(classify(&krb_error(12)).describe().contains("policy"));
        // Nothing readable.
        assert!(!classify(b"\x30\x00").is_conclusive());
        assert!(!classify(b"junk").is_conclusive());
        assert!(!classify(&tlv(0x61, &sequence(&[]))).is_conclusive());
    }

    /// A structurally valid AS-REP with a complete `[6] EncryptedData`.
    fn as_rep() -> Vec<u8> {
        tlv(
            0x6b,
            &sequence(&[
                tlv(0xa0, &integer(5)),  // pvno
                tlv(0xa1, &integer(11)), // msg-type: AS-REP
                tlv(0xa2, &general_string("CORP.LOCAL")),
                tlv(
                    0xa6,
                    &sequence(&[
                        tlv(0xa0, &integer(18)),                     // etype
                        tlv(0xa2, &tlv(0x04, b"not a real cipher")), // cipher
                    ]),
                ),
            ]),
        )
    }

    #[test]
    fn a_truncated_or_garbage_as_rep_is_inconclusive_not_roastable() {
        // The outer tag is right but the length claims more bytes than arrived.
        for answer in [
            vec![0x6b, 0x05, 0x30],
            vec![0x6b, 0x82, 0xFF, 0xFF, 0x30],
            vec![0x6b, 0x05, 0x30, 0x03, 0xa6],
        ] {
            let verdict = classify(&answer);
            assert!(!verdict.is_roastable(), "{answer:?} -> {verdict:?}");
            assert!(!verdict.is_conclusive(), "{answer:?} -> {verdict:?}");
        }
        // A complete outer message whose body is not a SEQUENCE.
        assert!(!classify(&tlv(0x6b, &integer(5))).is_conclusive());
        // A SEQUENCE with no [6] enc-part at all.
        assert!(!classify(&tlv(0x6b, &sequence(&[tlv(0xa0, &integer(5))]))).is_conclusive());
        // A [6] present but not wrapping a SEQUENCE.
        assert!(
            !classify(&tlv(0x6b, &sequence(&[tlv(0xa6, &integer(18))]))).is_conclusive(),
            "the enc-part must be an EncryptedData SEQUENCE"
        );
        // A [6] whose inner SEQUENCE is truncated.
        assert!(
            !classify(&tlv(0x6b, &sequence(&[tlv(0xa6, &[0x30, 0x05])]))).is_conclusive(),
            "a truncated EncryptedData is not a roastable account"
        );
        // The valid shape is the only one that reports the finding.
        assert_eq!(classify(&as_rep()), Verdict::Roastable);
    }

    fn krb_error(code: u32) -> Vec<u8> {
        tlv(
            0x7e,
            &sequence(&[
                tlv(0xa0, &integer(5)),          // pvno
                tlv(0xa1, &integer(30)),         // msg-type: KRB-ERROR
                tlv(0xa4, &generalized_time(0)), // ctime (not always present, but harmless)
                tlv(0xa6, &integer(i64::from(code))),
            ]),
        )
    }

    #[test]
    fn an_elastic_verdict_is_not_conclusive() {
        assert!(!Verdict::Inconclusive("x".into()).is_conclusive());
        assert!(Verdict::PreauthRequired.is_conclusive());
    }

    fn permit<'a>(cx: &'a mut Cx<'_>) -> Permit<'a, Elicit> {
        cx.authorize::<Elicit>(Technique::KerberosAs)
            .expect("an elicit lease covers an AS-REQ")
    }

    /// A mock KDC over UDP that answers with `answer`; the socket lives in the task.
    async fn kdc(answer: Vec<u8>) -> std::net::SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let reply = answer.clone();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            if let Ok((_, peer)) = socket.recv_from(&mut buffer).await {
                let _ = socket.send_to(&reply, peer).await;
            }
            // Keep the socket alive long enough for the client's read.
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        addr
    }

    #[tokio::test]
    async fn a_kdc_that_answers_without_preauth_is_roastable() {
        let addr = kdc(as_rep()).await;
        let gate = Gate::unlimited();
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::KerberosAs));
        let verdict = exchange_asreq(
            addr,
            "CORP.LOCAL",
            "alice",
            Duration::from_secs(2),
            &gate,
            &permit(&mut cx),
        )
        .await;
        assert_eq!(verdict, Verdict::Roastable, "{verdict:?}");
        assert!(verdict.describe().contains("no hash captured"));
    }

    #[tokio::test]
    async fn a_kdc_that_requires_preauth_says_the_account_exists() {
        let addr = kdc(krb_error(25)).await;
        let gate = Gate::unlimited();
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::KerberosAs));
        let verdict = exchange_asreq(
            addr,
            "CORP.LOCAL",
            "alice",
            Duration::from_secs(2),
            &gate,
            &permit(&mut cx),
        )
        .await;
        assert_eq!(verdict, Verdict::PreauthRequired);
        assert!(verdict.is_conclusive());
    }

    #[tokio::test]
    async fn a_silent_kdc_is_inconclusive_not_a_finding() {
        // A UDP socket bound to a port that will not answer: the exchange times out.
        let gate = Gate::unlimited();
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::KerberosAs));
        let verdict = exchange_asreq(
            std::net::SocketAddr::from(([127, 0, 0, 1], 88)),
            "CORP.LOCAL",
            "alice",
            Duration::from_millis(150),
            &gate,
            &permit(&mut cx),
        )
        .await;
        assert!(matches!(verdict, Verdict::Inconclusive(_)), "{verdict:?}");
        assert!(!verdict.is_conclusive());
    }
}
