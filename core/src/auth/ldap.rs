// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! LDAP simple bind (PLAN.md W5): the smallest honest authenticated check.
//!
//! One `BindRequest`, one `BindResponse`, and the result code. A simple bind is the check that a
//! credential is *valid*, which is exactly the `Elicit` class — a guess that a server answers — and
//! it is the same request an attacker's first pass makes, so the detection side gets a real
//! signature out of it.
//!
//! # What is never logged
//!
//! The request contains the password, so it is **not** captured into the sent log: only the
//! principal is recorded (`gate.note(PacketKind::AuthBind, …)`). A sent log that contained the
//! password would defeat the whole point of the vault.
//!
//! # Scope
//!
//! Plain LDAP (port 389) only. An LDAPS bind would need the TLS wrapper and, on most domains, a
//! certificate the target trusts; when a server refuses a simple bind over plain LDAP
//! (`confidentialityRequired`, code 8) the answer says so rather than being retried in cleartext.
use crate::{
    authority::Permit, core::Gate, creds::Secret, policy::Technique, sendlog::PacketKind, wire,
};
use std::time::{Duration, Instant};
use tokio::{io::AsyncReadExt, net::TcpStream};

/// The outcome of one bind attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bind {
    /// The server accepted the credential.
    Success,
    /// The server rejected the credential (result code 49).
    InvalidCredentials,
    /// The server answered with another LDAP result code.
    Failed { code: u8, reason: &'static str },
    /// The conversation could not be completed.
    Error(String),
}

impl Bind {
    /// True for the two answers that say something about the credential rather than the network.
    pub fn is_conclusive(&self) -> bool {
        matches!(self, Self::Success | Self::InvalidCredentials)
    }
    /// A sentence for the report. It never contains the password.
    pub fn describe(&self) -> String {
        match self {
            Self::Success => "the credential is valid".into(),
            Self::InvalidCredentials => {
                "the server rejected the credential (invalid credentials)".into()
            }
            Self::Failed { code, reason } => {
                format!("the server answered LDAP result {code}: {reason}")
            }
            Self::Error(e) => format!("the bind could not be completed: {e}"),
        }
    }
}

/// What a bind is sent to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    /// Parses `host:port` (defaulting to 389) or `host`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("the target is empty".into());
        }
        match text.rsplit_once(':') {
            Some((host, port)) => {
                let port: u16 = port
                    .parse()
                    .map_err(|_| format!("{text} does not name a port between 1 and 65535"))?;
                if host.is_empty() || port == 0 {
                    return Err(format!("{text} is not HOST:PORT"));
                }
                Ok(Self {
                    host: host.trim_matches(['[', ']']).to_string(),
                    port,
                })
            }
            None => Ok(Self {
                host: text.to_string(),
                port: 389,
            }),
        }
    }
    pub fn address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Encodes an LDAP `BindRequest` in a `LDAPMessage`.
///
/// ```text
/// SEQUENCE {
///   messageID INTEGER (1),
///   [APPLICATION 0] BindRequest {
///     version INTEGER (3),
///     name OCTET STRING,
///     [0] simple OCTET STRING
///   }
/// }
/// ```
pub fn bind_request(name: &str, password: &Secret) -> Vec<u8> {
    let mut auth = vec![0x80];
    push_len(&mut auth, password.len());
    auth.extend_from_slice(password.expose());
    let mut body = vec![0x02, 0x01, 0x03];
    push_string(&mut body, 0x04, name.as_bytes());
    body.extend_from_slice(&auth);
    let mut request = vec![0x60];
    push_len(&mut request, body.len());
    request.extend_from_slice(&body);
    let mut message = vec![0x02, 0x01, 0x01];
    message.extend_from_slice(&request);
    let mut out = vec![0x30];
    push_len(&mut out, message.len());
    out.extend_from_slice(&message);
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

fn push_string(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    push_len(out, value.len());
    out.extend_from_slice(value);
}

/// Parses the result code out of an LDAPMessage containing a `BindResponse`.
pub fn bind_result_code(message: &[u8]) -> Option<u8> {
    let (body, _) = tlv(message, 0x30)?;
    // Walk the message: messageID, then the BindResponse.
    let mut at = 0;
    let (id, next) = tlv(&body[at..], 0x02)?;
    at += next;
    let _ = id;
    let (response, _) = tlv(&body[at..], 0x61)?;
    let (code, _) = tlv(&response, 0x0a)?;
    code.first().copied()
}

/// Reads one TLV at the start of `data`: returns `(value, consumed)`.
fn tlv(data: &[u8], want: u8) -> Option<(Vec<u8>, usize)> {
    if data.len() < 2 || data[0] != want {
        return None;
    }
    let (len, header) = read_len(&data[1..])?;
    let start = 1 + header;
    let end = start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((data[start..end].to_vec(), end))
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

fn result_name(code: u8) -> &'static str {
    match code {
        1 => "operations error",
        8 => "a confidential bind is required (the server refuses a cleartext simple bind)",
        32 => "no such object",
        49 => "invalid credentials",
        50 => "insufficient access",
        51 => "the server is busy",
        52 => "the server is unavailable",
        53 => "the server is unwilling to perform the operation",
        65 => "the server refused the connection object",
        _ => "an LDAP result this build does not name",
    }
}

/// Performs one LDAP simple bind and returns the outcome.
///
/// The permit is the authority for the attempt and must be the `Elicit` class, which is what an
/// authenticated guess is. The request is never written to the sent log.
pub async fn bind(
    target: &Target,
    name: &str,
    password: &Secret,
    limit: Duration,
    gate: &Gate,
    permit: &Permit<'_, crate::authority::Elicit>,
) -> Bind {
    let _ = permit.technique();
    gate.note(PacketKind::AuthBind, format!("LDAP simple bind as {name}"));
    let mut stream = match connect(target, limit, gate).await {
        Ok(stream) => stream,
        Err(e) => return Bind::Error(e),
    };
    let request = bind_request(name, password);
    let write = tokio::time::timeout(limit, wire::write_all(&mut stream, &request, permit)).await;
    match write {
        Err(_) => return Bind::Error("the bind request timed out".into()),
        Ok(Err(e)) => return Bind::Error(format!("the bind request failed: {e}")),
        Ok(Ok(())) => {}
    }
    let mut buffer = [0u8; 1024];
    let deadline = Instant::now() + limit + Duration::from_secs(2);
    let mut data = vec![];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, stream.read(&mut buffer)).await {
            Err(_) => return Bind::Error("the server did not answer the bind".into()),
            Ok(Err(e)) => return Bind::Error(format!("reading the answer failed: {e}")),
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                data.extend_from_slice(&buffer[..n]);
                if let Some(code) = bind_result_code(&data) {
                    return match code {
                        0 => Bind::Success,
                        49 => Bind::InvalidCredentials,
                        other => Bind::Failed {
                            code: other,
                            reason: result_name(other),
                        },
                    };
                }
            }
        }
    }
    Bind::Error("the server closed the connection without a bind response".into())
}

/// Connects, through the run's pivot route when one is set.
pub(crate) async fn connect(
    target: &Target,
    limit: Duration,
    gate: &Gate,
) -> Result<TcpStream, String> {
    match gate.route() {
        None => {
            let address = target.address();
            match tokio::time::timeout(limit, TcpStream::connect(address.as_str())).await {
                Err(_) => Err(format!("connecting to {address} timed out")),
                Ok(Err(e)) => Err(format!("connecting to {address}: {e}")),
                Ok(Ok(stream)) => Ok(stream),
            }
        }
        Some(route) => {
            let permit = gate
                .authorize::<crate::authority::Traverse>(Technique::SocksPivot)
                .map_err(|d| d.explain())?;
            crate::transport::dial(route, &target.address(), limit, &permit).await
        }
    }
}

/// The permit type this module writes with, named so a caller can mint the right one.
pub type BindPermit<'a> = Permit<'a, crate::authority::Elicit>;

/// The class a bind is: an elicitation, never an observation and never a mutation.
pub const fn class() -> crate::policy::Hazard {
    crate::policy::Technique::LdapBind.hazard()
}

/// Runs a search: bind (anonymously unless credentials are given), then one query.
///
/// Returns the object name and its attributes (keys lower-cased) for every entry, and stops at the
/// `SearchResultDone` message. The permit is the authority and must be `Elicit`.
#[allow(clippy::too_many_arguments)]
pub async fn search(
    target: &Target,
    base: &str,
    filter: &Filter,
    attributes: &[&str],
    size_limit: u32,
    creds: Option<(&str, &Secret)>,
    limit: Duration,
    gate: &Gate,
    permit: &Permit<'_, crate::authority::Elicit>,
) -> Result<Vec<(String, std::collections::BTreeMap<String, Vec<String>>)>, String> {
    gate.note(
        PacketKind::AuthBind,
        format!("LDAP search under {base} for {attributes:?}"),
    );
    let mut stream = connect(target, limit, gate)
        .await
        .map_err(|e| format!("connecting to {}: {e}", target.address()))?;
    let (name, secret) = match creds {
        Some((name, secret)) => (name.to_string(), secret.clone()),
        None => (String::new(), Secret::new("")),
    };
    let bind = bind_request(&name, &secret);
    if let Err(e) = crate::wire::write_all(&mut stream, &bind, permit).await {
        return Err(format!("sending the bind failed: {e}"));
    }
    let deadline = Instant::now() + limit + Duration::from_secs(5);
    let mut buffer = Vec::new();
    let code = read_until_message(&mut stream, &mut buffer, deadline).await?;
    if let Some(code) = code
        && code != 0
    {
        return Err(format!(
            "the bind was refused with LDAP result {code}; pass credentials for a directory that does \
             not allow anonymous search"
        ));
    }
    let request = search_request(base, filter, attributes, size_limit, 2);
    if let Err(e) = crate::wire::write_all(&mut stream, &request, permit).await {
        return Err(format!("sending the search failed: {e}"));
    }
    let mut entries = vec![];
    loop {
        let message = match take_message(&mut buffer) {
            Some(message) => message,
            None => {
                let mut chunk = [0u8; 8192];
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err("the search timed out".into());
                }
                match tokio::time::timeout(left, stream.read(&mut chunk)).await {
                    Err(_) => return Err("the search timed out".into()),
                    Ok(Err(e)) => return Err(format!("reading the search results failed: {e}")),
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        buffer.extend_from_slice(&chunk[..n]);
                        continue;
                    }
                }
            }
        };
        match message_kind(&message) {
            Some(Kind::SearchEntry) => {
                if let Some(entry) = parse_entry(&message) {
                    entries.push(entry);
                }
            }
            Some(Kind::SearchDone) => {
                let code = message_result_code(&message).unwrap_or(0);
                if code != 0 {
                    return Err(format!("the search failed with LDAP result {code}"));
                }
                break;
            }
            Some(Kind::BindResponse) => {
                let code = message_result_code(&message).unwrap_or(0);
                if code != 0 {
                    return Err(format!("the bind was refused with LDAP result {code}"));
                }
            }
            _ => {}
        }
    }
    Ok(entries)
}

/// Reads one complete LDAP message and returns its result code when it has one.
async fn read_until_message(
    stream: &mut tokio::net::TcpStream,
    buffer: &mut Vec<u8>,
    deadline: Instant,
) -> Result<Option<u8>, String> {
    loop {
        if let Some(message) = take_message(buffer) {
            return Ok(message_result_code(&message));
        }
        let mut chunk = [0u8; 4096];
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("the server did not answer the bind".into());
        }
        match tokio::time::timeout(left, stream.read(&mut chunk)).await {
            Err(_) => return Err("the server did not answer the bind".into()),
            Ok(Err(e)) => return Err(format!("reading the bind answer failed: {e}")),
            Ok(Ok(0)) => return Err("the server closed before answering the bind".into()),
            Ok(Ok(n)) => buffer.extend_from_slice(&chunk[..n]),
        }
    }
}

/// Removes one complete top-level LDAP message from `buffer`.
pub(crate) fn take_message(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    if buffer.len() < 2 || buffer[0] != 0x30 {
        // Not a message we understand; drop one byte so a desynchronised stream cannot spin.
        if !buffer.is_empty() {
            buffer.remove(0);
        }
        return None;
    }
    let (len, header) = read_len(&buffer[1..])?;
    let total = 1 + header + len;
    if buffer.len() < total {
        return None;
    }
    let message = buffer[..total].to_vec();
    buffer.drain(..total);
    Some(message)
}

/// The message splitter, for tests that check a fragmented stream.
#[cfg(test)]
pub(crate) fn split_message(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    take_message(buffer)
}

/// A search filter, as much as the directory module needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Filter {
    /// `(attribute=*)`: the attribute is present.
    Present(&'static str),
    /// `(&(a)(b)...)`.
    And(Vec<Filter>),
}

/// Encodes one TLV (the existing `tlv` is a parser, so the encoder has its own name).
fn enc(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    push_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn integer_bytes(value: i64) -> Vec<u8> {
    let mut bytes = value.to_be_bytes().to_vec();
    while bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
        bytes.remove(0);
    }
    bytes
}

fn encode_filter(filter: &Filter) -> Vec<u8> {
    match filter {
        Filter::Present(attribute) => {
            // Context tag [7] is the `present` choice.
            let mut out = vec![0x87];
            push_len(&mut out, attribute.len());
            out.extend_from_slice(attribute.as_bytes());
            out
        }
        Filter::And(parts) => {
            // Context tag [0] is the `and` choice, whose content is the SET OF filters.
            let mut content = Vec::new();
            for part in parts {
                content.extend_from_slice(&encode_filter(part));
            }
            enc(0xa0, &content)
        }
    }
}

/// Builds an LDAP `SearchRequest` in an `LDAPMessage`.
///
/// ```text
/// SEQUENCE {
///   messageID INTEGER,
///   [APPLICATION 3] SearchRequest {
///     baseObject OCTET STRING, scope ENUMERATED, derefAliases ENUMERATED,
///     sizeLimit INTEGER, timeLimit INTEGER, typesOnly BOOLEAN,
///     filter, attributes SEQUENCE OF OCTET STRING
///   }
/// }
/// ```
pub fn search_request(
    base: &str,
    filter: &Filter,
    attributes: &[&str],
    size_limit: u32,
    message_id: i32,
) -> Vec<u8> {
    let mut body = Vec::new();
    push_string(&mut body, 0x04, base.as_bytes());
    body.extend(enc(0x0a, &[2])); // scope: wholeSubtree
    body.extend(enc(0x0a, &[0])); // derefAliases: never
    body.extend(enc(0x02, &integer_bytes(i64::from(size_limit))));
    body.extend(enc(0x02, &[0])); // timeLimit: none
    body.extend(enc(0x01, &[0])); // typesOnly: false
    body.extend(encode_filter(filter));
    let mut strings = Vec::new();
    for attribute in attributes {
        strings.extend(tlv_encode(0x04, attribute.as_bytes()));
    }
    body.extend(enc(0x30, &strings));
    let op = enc(0x63, &body); // [APPLICATION 3]
    let mut message = Vec::new();
    message.extend(enc(0x02, &integer_bytes(i64::from(message_id))));
    message.extend(op);
    enc(0x30, &message)
}

fn tlv_encode(tag: u8, content: &[u8]) -> Vec<u8> {
    enc(tag, content)
}

/// Which protocol operation an `LDAPMessage` carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    BindResponse,
    SearchEntry,
    SearchDone,
    Other,
}

/// The operation a message carries.
pub fn message_kind(message: &[u8]) -> Option<Kind> {
    let (body, _) = tlv(message, 0x30)?;
    let (_, first) = tlv(&body, 0x02)?;
    Some(match body.get(first).copied()? {
        0x61 => Kind::BindResponse,
        0x64 => Kind::SearchEntry,
        0x65 => Kind::SearchDone,
        _ => Kind::Other,
    })
}

/// The result code of a Bind or SearchResultDone message.
pub fn message_result_code(message: &[u8]) -> Option<u8> {
    let (body, _) = tlv(message, 0x30)?;
    let (_, first) = tlv(&body, 0x02)?;
    let op_tag = body.get(first).copied()?;
    let (content, _) = tlv(&body[first..], op_tag)?;
    let (code, _) = tlv(&content, 0x0a)?;
    code.first().copied()
}

/// Parses a `SearchResultEntry`: the object name and its attributes (keys lower-cased).
pub fn parse_entry(
    message: &[u8],
) -> Option<(String, std::collections::BTreeMap<String, Vec<String>>)> {
    let (body, _) = tlv(message, 0x30)?;
    let (_, first) = tlv(&body, 0x02)?;
    let (op, _) = tlv(&body[first..], 0x64)?;
    let (name, used) = tlv(&op, 0x04)?;
    let name = String::from_utf8_lossy(&name).to_string();
    let (attributes, _) = tlv(&op[used..], 0x30)?;
    let mut map: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    let mut cursor = 0;
    while cursor < attributes.len() {
        let (entry, used) = tlv(&attributes[cursor..], 0x30)?;
        let (kind, kind_used) = tlv(&entry, 0x04)?;
        let kind = String::from_utf8_lossy(&kind).to_ascii_lowercase();
        let (values, _) = tlv(&entry[kind_used..], 0x31)?;
        let mut list = vec![];
        let mut vat = 0;
        while vat < values.len() {
            let (value, used) = tlv(&values[vat..], 0x04)?;
            list.push(String::from_utf8_lossy(&value).to_string());
            vat += used;
        }
        map.entry(kind).or_default().extend(list);
        cursor += used;
        if used == 0 {
            break;
        }
    }
    Some((name, map))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{Cx, Lease};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    /// A mock LDAP server: reads one BindRequest and answers with `code`.
    async fn server(code: u8) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = socket.read(&mut buf).await;
                // LDAPMessage { messageID 1, [APPLICATION 1] BindResponse { ENUMERATED code, "", "" } }
                let response = vec![
                    0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, code, 0x04, 0x00, 0x04,
                    0x00,
                ];
                let _ = socket.write_all(&response).await;
            }
        });
        addr
    }

    fn gate_and_permit<'a>(cx: &'a mut Cx<'a>) -> Permit<'a, crate::authority::Elicit> {
        cx.authorize::<crate::authority::Elicit>(Technique::LdapBind)
            .expect("an elicit lease covers a bind")
    }

    #[tokio::test]
    async fn a_successful_bind_is_reported_as_success() {
        let addr = server(0).await;
        let target = Target {
            host: "127.0.0.1".into(),
            port: addr.port(),
        };
        let gate = Gate::unlimited();
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::LdapBind));
        let secret = Secret::new("hunter2");
        let result = bind(
            &target,
            "cn=alice,dc=corp,dc=local",
            &secret,
            Duration::from_secs(5),
            &gate,
            &gate_and_permit(&mut cx),
        )
        .await;
        assert_eq!(result, Bind::Success);
        assert!(result.is_conclusive());
        assert!(result.describe().contains("valid"));
    }

    #[tokio::test]
    async fn invalid_credentials_are_reported_as_such_and_are_conclusive() {
        let addr = server(49).await;
        let target = Target {
            host: "127.0.0.1".into(),
            port: addr.port(),
        };
        let gate = Gate::unlimited();
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::LdapBind));
        let result = bind(
            &target,
            "alice",
            &Secret::new("wrong"),
            Duration::from_secs(5),
            &gate,
            &gate_and_permit(&mut cx),
        )
        .await;
        assert_eq!(result, Bind::InvalidCredentials);
        assert!(result.is_conclusive());
        assert!(result.describe().contains("rejected"));
    }

    #[tokio::test]
    async fn a_confidentiality_required_answer_is_named_not_retried() {
        let addr = server(8).await;
        let target = Target {
            host: "127.0.0.1".into(),
            port: addr.port(),
        };
        let gate = Gate::unlimited();
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::LdapBind));
        let result = bind(
            &target,
            "alice",
            &Secret::new("x"),
            Duration::from_secs(5),
            &gate,
            &gate_and_permit(&mut cx),
        )
        .await;
        match &result {
            Bind::Failed { code, reason } => {
                assert_eq!(*code, 8);
                assert!(reason.contains("cleartext"), "{reason}");
            }
            other => panic!("expected a failed bind, got {other:?}"),
        }
        assert!(!result.is_conclusive());
    }

    #[tokio::test]
    async fn an_unreachable_server_is_an_error_not_a_panic() {
        let gate = Gate::unlimited();
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::LdapBind));
        let result = bind(
            &Target {
                host: "127.0.0.1".into(),
                port: 1,
            },
            "alice",
            &Secret::new("x"),
            Duration::from_millis(300),
            &gate,
            &gate_and_permit(&mut cx),
        )
        .await;
        assert!(matches!(result, Bind::Error(_)), "{result:?}");
    }

    #[test]
    fn the_request_is_a_well_formed_ldap_message() {
        let request = bind_request("cn=alice", &Secret::new("pw"));
        // Outer SEQUENCE, long form only when needed; here it is short form.
        assert_eq!(request[0], 0x30);
        // The password appears exactly once, in the simple-auth field, and nothing before it.
        let password_at = request
            .windows(2)
            .position(|w| w == b"pw")
            .expect("password present");
        assert_eq!(
            request[password_at - 1],
            0x02,
            "the [0] simple auth length is 2"
        );
        // Over-long values switch to the long form of the length encoding.
        let long = bind_request(&"cn=".repeat(100), &Secret::new(&"p".repeat(200)));
        assert_eq!(long[0], 0x30);
        assert!(
            long[1] & 0x80 != 0,
            "the outer length must use the long form"
        );
    }

    #[test]
    fn a_result_code_is_read_from_a_real_shaped_response() {
        let response = vec![
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x31, 0x04, 0x00, 0x04, 0x00,
        ];
        assert_eq!(bind_result_code(&response), Some(49));
        assert_eq!(bind_result_code(&[0x30, 0x00]), None);
    }

    #[test]
    fn a_target_defaults_to_389_and_refuses_nonsense() {
        assert_eq!(Target::parse("dc1.corp.local").unwrap().port, 389);
        assert_eq!(Target::parse("10.0.0.5:1389").unwrap().port, 1389);
        assert_eq!(Target::parse("[::1]:389").unwrap().host, "::1");
        assert!(Target::parse("").is_err());
        assert!(Target::parse("host:0").is_err());
        assert!(Target::parse("host:notaport").is_err());
    }

    #[test]
    fn a_bind_is_an_elicitation() {
        assert_eq!(class(), crate::policy::Hazard::Elicit);
        assert_eq!(
            crate::policy::Technique::of_packet(PacketKind::AuthBind),
            Technique::LdapBind
        );
    }
}
