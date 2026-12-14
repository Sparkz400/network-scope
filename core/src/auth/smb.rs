// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! SMB2 session setup with NTLMv2 (PLAN.md W5): the authenticated check that matters in a domain.
//!
//! The exchange is the real one, four messages over one TCP connection:
//!
//! 1. `NEGOTIATE` (dialects up to 3.1.1, signing enabled),
//! 2. `SESSION_SETUP` with a SPNEGO-wrapped NTLM `NEGOTIATE_MESSAGE` (Type 1),
//! 3. the server's `CHALLENGE_MESSAGE` (Type 2), which carries the 8-byte server challenge,
//! 4. `SESSION_SETUP` with a SPNEGO-wrapped `AUTHENTICATE_MESSAGE` (Type 3) computed from the
//!    password with [`crate::auth::ntlm`].
//!
//! The answer is the SMB2 status the server returns, and three of them matter more than the rest:
//! `STATUS_LOGON_FAILURE` (the credential is wrong), `STATUS_ACCOUNT_LOCKED_OUT` and
//! `STATUS_ACCOUNT_DISABLED` — the states the lockout preflight exists to keep a spray away from.
//!
//! # What is never logged
//!
//! Session setup carries the NTLM response, and the response is derived from the password, so the
//! request is never captured into the sent log. Only the fact of the attempt is recorded.
use crate::{
    authority::Permit, core::Gate, creds::Secret, policy::Technique, sendlog::PacketKind,
    service::smb,
};
use std::time::Duration;
use tokio::{io::AsyncReadExt, net::TcpStream};

/// Where a login is sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    /// Parses `host[:port]`, defaulting to 445.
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
                port: 445,
            }),
        }
    }
    pub fn address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// The outcome of one SMB login attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Login {
    /// The server accepted the credential (a session was established, then abandoned).
    Success,
    /// The credential is wrong.
    LogonFailure,
    /// The account is locked — the state the preflight exists to avoid.
    AccountLocked,
    /// The account is disabled; the password was probably right.
    AccountDisabled,
    /// The password must be changed before the account can be used.
    PasswordExpired,
    /// The server answered with another status.
    Other(u32),
    /// The exchange could not be completed.
    Error(String),
}

impl Login {
    /// True when the answer is about the credential rather than the network.
    pub fn is_conclusive(&self) -> bool {
        matches!(
            self,
            Self::Success | Self::LogonFailure | Self::AccountLocked | Self::AccountDisabled
        )
    }
    /// A sentence for the report. It never contains the password.
    pub fn describe(&self) -> String {
        match self {
            Self::Success => "the credential is valid (SMB session established)".into(),
            Self::LogonFailure => {
                "the server rejected the credential (STATUS_LOGON_FAILURE)".into()
            }
            Self::AccountLocked => {
                "the account is locked out (STATUS_ACCOUNT_LOCKED_OUT): stop spraying it".into()
            }
            Self::AccountDisabled => "the account is disabled (STATUS_ACCOUNT_DISABLED)".into(),
            Self::PasswordExpired => "the password is expired (STATUS_PASSWORD_EXPIRED)".into(),
            Self::Other(status) => format!("the server answered status 0x{status:08X}"),
            Self::Error(e) => format!("the login could not be completed: {e}"),
        }
    }
    /// The status code, when the server answered.
    pub fn status(&self) -> Option<u32> {
        match self {
            Self::Success => Some(0),
            Self::LogonFailure => Some(0xC000_006D),
            Self::AccountLocked => Some(0xC000_0234),
            Self::AccountDisabled => Some(0xC000_0072),
            Self::PasswordExpired => Some(0xC000_0071),
            Self::Other(status) => Some(*status),
            Self::Error(_) => None,
        }
    }
}

/// Maps an SMB2 status to a login result.
pub fn from_status(status: u32) -> Login {
    match status {
        0 => Login::Success,
        0xC000_006D | 0xC000_006A => Login::LogonFailure,
        0xC000_0234 => Login::AccountLocked,
        0xC000_0072 => Login::AccountDisabled,
        0xC000_0071 => Login::PasswordExpired,
        other => Login::Other(other),
    }
}

const STATUS_MORE_PROCESSING_REQUIRED: u32 = 0xC000_0016;

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match content.len() {
        n if n < 128 => v.push(n as u8),
        n if n < 256 => v.extend([0x81, n as u8]),
        n => v.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    v.extend(content);
    v
}

/// Wraps an NTLM Type 3 message in a SPNEGO `NegTokenResp`, which is what a Windows server expects
/// in the second `SESSION_SETUP`.
fn spnego_type3(type3: &[u8]) -> Vec<u8> {
    let neg_state = der(0x0a, &[1]); // accept-incomplete
    let supported = der(0xa0, &neg_state);
    let response = der(0xa2, &der(0x04, type3));
    der(0xa1, &der(0x30, &[supported, response].concat()))
}

/// Builds the NTLM `AUTHENTICATE_MESSAGE` (Type 3).
///
/// Layout follows MS-NLMP 2.2.1.3: the seven `SecBuffer`s, then the payload (domain, user,
/// workstation, LM response, NT response). The version block is included because the Type 1 this
/// program sends sets `NEGOTIATE_VERSION`; the MIC is omitted, which is allowed because the Type 1
/// does not request `MIC_PRESENT` in its AV pairs.
pub fn type3(
    user: &str,
    domain: &str,
    password: &Secret,
    server_challenge: [u8; 8],
    client_challenge: [u8; 8],
    timestamp: u64,
) -> Vec<u8> {
    let (_proof, nt_response) = crate::auth::ntlm::v2_response(
        user,
        domain,
        password.expose_str(),
        server_challenge,
        client_challenge,
        timestamp,
    );
    let domain_bytes = crate::auth::ntlm::utf16le(&domain.to_uppercase());
    let user_bytes = crate::auth::ntlm::utf16le(user);
    let workstation = crate::auth::ntlm::utf16le("NETWORKSCOPE");
    let lm_response = [0u8; 24];
    const HEADER: usize = 64 + 8; // fields + version block
    let domain_at = HEADER;
    let user_at = domain_at + domain_bytes.len();
    let workstation_at = user_at + user_bytes.len();
    let lm_at = workstation_at + workstation.len();
    let nt_at = lm_at + lm_response.len();

    fn field(len: usize, offset: usize) -> Vec<u8> {
        let mut f = Vec::with_capacity(8);
        f.extend((len as u16).to_le_bytes());
        f.extend((len as u16).to_le_bytes());
        f.extend((offset as u32).to_le_bytes());
        f
    }

    let mut m = b"NTLMSSP\0".to_vec();
    m.extend(3u32.to_le_bytes());
    m.extend(field(lm_response.len(), lm_at));
    m.extend(field(nt_response.len(), nt_at));
    m.extend(field(domain_bytes.len(), domain_at));
    m.extend(field(user_bytes.len(), user_at));
    m.extend(field(workstation.len(), workstation_at));
    m.extend(field(0, 0)); // no session key
    // The flags the Type 1 negotiated: Unicode, request target, NTLM, always sign, extended
    // session security, version, 128-bit, key exchange, 56-bit.
    m.extend(0xE208_8205u32.to_le_bytes());
    m.extend([0u8; 8]); // version, zeroed as the Type 1 sent it
    debug_assert_eq!(m.len(), HEADER);
    m.extend(domain_bytes);
    m.extend(user_bytes);
    m.extend(workstation);
    m.extend(lm_response);
    m.extend(nt_response);
    m
}

/// Finds the server challenge in a `SESSION_SETUP` reply that carries an NTLM `CHALLENGE_MESSAGE`.
///
/// The reply is a SPNEGO blob somewhere inside the SMB2 security buffer; the NTLM message is found
/// by its signature rather than by walking SPNEGO, which keeps this independent of how a particular
/// server nests its tokens.
pub fn parse_challenge(reply: &[u8]) -> Option<[u8; 8]> {
    let at = reply.windows(8).position(|w| w == b"NTLMSSP\0")?;
    // message type must be 2 (challenge)
    let kind = reply.get(at + 8..at + 12)?;
    if u32::from_le_bytes(kind.try_into().ok()?) != 2 {
        return None;
    }
    let challenge = reply.get(at + 24..at + 32)?;
    challenge.try_into().ok()
}

/// The SMB2 status in a reply frame (after the 4-byte NetBIOS length).
pub fn reply_status(frame: &[u8]) -> Option<u32> {
    let header = frame.get(4..)?;
    Some(u32::from_le_bytes(header.get(8..12)?.try_into().ok()?))
}

/// The session id a reply assigned (header offset 40..48).
pub fn reply_session_id(frame: &[u8]) -> u64 {
    frame
        .get(4 + 40..4 + 48)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

/// The SMB2 `SESSION_SETUP` request carrying `token`, on an existing session.
pub fn session_setup(token: &[u8], session_id: u64, message_id: u64) -> Vec<u8> {
    let mut m = smb::smb2_header(1, message_id);
    m[40..48].copy_from_slice(&session_id.to_le_bytes());
    m.extend(25u16.to_le_bytes()); // structure size
    m.push(0); // flags
    m.push(1); // signing enabled
    m.extend(1u32.to_le_bytes()); // capabilities: DFS
    m.extend([0; 4]); // channel
    m.extend(88u16.to_le_bytes()); // security buffer offset
    m.extend((token.len() as u16).to_le_bytes());
    m.extend([0; 8]); // previous session id
    m.extend(token);
    smb::netbios_frame(m)
}

async fn read_frame(stream: &mut TcpStream, limit: Duration) -> Result<Vec<u8>, String> {
    let mut length = [0u8; 4];
    tokio::time::timeout(limit, stream.read_exact(&mut length))
        .await
        .map_err(|_| "the server did not answer".to_string())?
        .map_err(|e| format!("reading the reply length failed: {e}"))?;
    let len = u32::from_be_bytes([0, length[1], length[2], length[3]]) as usize;
    if len == 0 || len > 1 << 20 {
        return Err(format!(
            "the server announced an impossible frame size ({len})"
        ));
    }
    let mut body = vec![0u8; len];
    tokio::time::timeout(limit, stream.read_exact(&mut body))
        .await
        .map_err(|_| "the server did not finish its reply".to_string())?
        .map_err(|e| format!("reading the reply failed: {e}"))?;
    let mut frame = length.to_vec();
    frame.extend(body);
    Ok(frame)
}

/// Performs one SMB2 login.
///
/// The permit is the authority for the attempt and must be `Elicit`. The request is never written
/// to the sent log: it carries a response derived from the password.
pub async fn login(
    target: &Target,
    user: &str,
    domain: &str,
    password: &Secret,
    limit: Duration,
    gate: &Gate,
    permit: &Permit<'_, crate::authority::Elicit>,
) -> Login {
    let _ = permit.technique();
    gate.note(
        PacketKind::AuthBind,
        format!(
            "SMB NTLMv2 login as {}\\{user}",
            if domain.is_empty() { "." } else { domain }
        ),
    );
    let mut stream = match connect(target, limit, gate).await {
        Ok(s) => s,
        Err(e) => return Login::Error(e),
    };
    // 1. NEGOTIATE.
    let negotiate = smb::smb2_negotiate_request();
    if let Err(e) = send(&mut stream, &negotiate, limit, permit).await {
        return Login::Error(e);
    }
    if let Err(e) = read_frame(&mut stream, limit).await {
        return Login::Error(e);
    }
    // 2. SESSION_SETUP with the NTLM Type 1 the service detector already builds.
    let type1 = smb::smb2_session_setup_request();
    if let Err(e) = send(&mut stream, &type1, limit, permit).await {
        return Login::Error(e);
    }
    let challenge_reply = match read_frame(&mut stream, limit).await {
        Ok(frame) => frame,
        Err(e) => return Login::Error(e),
    };
    let status = reply_status(&challenge_reply).unwrap_or(0);
    if status != STATUS_MORE_PROCESSING_REQUIRED {
        // Some servers reject the first blob outright (no NTLM, signing required, ...).
        return from_status(status);
    }
    let Some(server_challenge) = parse_challenge(&challenge_reply) else {
        return Login::Error("the server's challenge did not contain an NTLM message".into());
    };
    let session_id = reply_session_id(&challenge_reply);
    // 3. SESSION_SETUP with the NTLM Type 3.
    let client_challenge = crate::auth::ntlm::client_challenge();
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let type3 = type3(
        user,
        domain,
        password,
        server_challenge,
        client_challenge,
        timestamp,
    );
    let request = session_setup(&spnego_type3(&type3), session_id, 2);
    if let Err(e) = send(&mut stream, &request, limit, permit).await {
        return Login::Error(e);
    }
    match read_frame(&mut stream, limit).await {
        Ok(frame) => reply_status(&frame).map_or(
            Login::Error("the final reply had no SMB2 header".into()),
            from_status,
        ),
        Err(e) => Login::Error(e),
    }
}

async fn send(
    stream: &mut TcpStream,
    frame: &[u8],
    limit: Duration,
    permit: &Permit<'_, crate::authority::Elicit>,
) -> Result<(), String> {
    match tokio::time::timeout(limit, crate::wire::write_all(stream, frame, permit)).await {
        Err(_) => Err("sending the request timed out".into()),
        Ok(Err(e)) => Err(format!("sending the request failed: {e}")),
        Ok(Ok(())) => Ok(()),
    }
}

async fn connect(target: &Target, limit: Duration, gate: &Gate) -> Result<TcpStream, String> {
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

/// The class a login is: an elicitation, never a mutation.
pub const fn class() -> crate::policy::Hazard {
    Technique::SmbLogin.hazard()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{Cx, Lease};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    fn permit<'a>(cx: &'a mut Cx<'_>) -> Permit<'a, crate::authority::Elicit> {
        cx.authorize::<crate::authority::Elicit>(Technique::SmbLogin)
            .expect("an elicit lease covers a login")
    }

    #[test]
    fn a_target_defaults_to_445() {
        assert_eq!(Target::parse("dc1.corp.local").unwrap().port, 445);
        assert_eq!(Target::parse("10.0.0.5:4455").unwrap().port, 4455);
        assert!(Target::parse("").is_err());
        assert!(Target::parse("host:0").is_err());
    }

    #[test]
    fn the_type3_message_is_shaped_as_ms_nlmp_requires() {
        let type3 = type3(
            "alice",
            "CORP",
            &Secret::new("Password123"),
            [0x11; 8],
            [0x22; 8],
            0x0102030405060708,
        );
        assert_eq!(&type3[..8], b"NTLMSSP\0");
        assert_eq!(u32::from_le_bytes(type3[8..12].try_into().unwrap()), 3);
        let field = |at: usize| {
            let len = u16::from_le_bytes(type3[at..at + 2].try_into().unwrap()) as usize;
            let offset = u32::from_le_bytes(type3[at + 4..at + 8].try_into().unwrap()) as usize;
            (len, offset)
        };
        let (nt_len, nt_at) = field(20);
        let (domain_len, domain_at) = field(28);
        let (user_len, user_at) = field(36);
        assert_eq!(domain_len, "CORP".encode_utf16().count() * 2);
        assert_eq!(user_len, "alice".encode_utf16().count() * 2);
        assert_eq!(&type3[domain_at..domain_at + domain_len], b"C\0O\0R\0P\0");
        assert_eq!(&type3[user_at..user_at + user_len], b"a\0l\0i\0c\0e\0");
        // The NT response is the proof plus the blob, so it is longer than 16 bytes and the proof
        // is the HMAC of the server challenge and the blob.
        assert!(nt_len > 16);
        let response = &type3[nt_at..nt_at + nt_len];
        let v2 = crate::auth::ntlm::v2_hash("alice", "CORP", "Password123");
        let mut input = vec![0x11; 8];
        input.extend_from_slice(&response[16..]);
        assert_eq!(
            crate::auth::ntlm::hmac_md5(&v2, &input).as_slice(),
            &response[..16]
        );
    }

    #[test]
    fn a_challenge_is_found_by_its_signature() {
        // A SESSION_SETUP reply with an SPNEGO-wrapped NTLM challenge inside the security buffer.
        let mut challenge_message = b"NTLMSSP\0".to_vec();
        challenge_message.extend(2u32.to_le_bytes());
        challenge_message.extend([0u8; 8]); // target name fields
        challenge_message.extend([0u8; 4]); // flags
        challenge_message.extend([0xAB; 8]); // server challenge
        challenge_message.extend([0u8; 16]); // reserved + target info fields
        let mut reply = vec![0u8; 4];
        reply.extend([0u8; 88]);
        reply.extend(challenge_message);
        assert_eq!(parse_challenge(&reply), Some([0xAB; 8]));
        assert_eq!(parse_challenge(b"no ntlm here"), None);
    }

    #[test]
    fn statuses_map_to_the_answers_that_matter() {
        assert_eq!(from_status(0), Login::Success);
        assert_eq!(from_status(0xC000_006D), Login::LogonFailure);
        assert_eq!(from_status(0xC000_0234), Login::AccountLocked);
        assert_eq!(from_status(0xC000_0072), Login::AccountDisabled);
        assert_eq!(from_status(0xC000_0071), Login::PasswordExpired);
        assert!(matches!(from_status(0x1234_5678), Login::Other(_)));
        assert!(Login::AccountLocked.describe().contains("locked out"));
        assert!(Login::LogonFailure.is_conclusive());
        assert!(!Login::Error("x".into()).is_conclusive());
        assert_eq!(Login::AccountLocked.status(), Some(0xC000_0234));
    }

    /// A mock SMB2 server: answers NEGOTIATE, challenges SESSION_SETUP, and verifies the NTLMv2
    /// response before answering with `status`.
    async fn server(
        status: u32,
        expected: (&'static str, &'static str, &'static str),
    ) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut length = [0u8; 4];
            // NEGOTIATE
            if socket.read_exact(&mut length).await.is_err() {
                return;
            }
            let mut body =
                vec![0u8; u32::from_be_bytes([0, length[1], length[2], length[3]]) as usize];
            if socket.read_exact(&mut body).await.is_err() {
                return;
            }
            let _ = socket.write_all(&reply_frame(0, 0)).await;
            // SESSION_SETUP 1 -> challenge
            if socket.read_exact(&mut length).await.is_err() {
                return;
            }
            let mut body =
                vec![0u8; u32::from_be_bytes([0, length[1], length[2], length[3]]) as usize];
            if socket.read_exact(&mut body).await.is_err() {
                return;
            }
            let server_challenge = [0x5Au8; 8];
            let _ = socket.write_all(&challenge_frame(server_challenge)).await;
            // SESSION_SETUP 2 -> verify and answer
            if socket.read_exact(&mut length).await.is_err() {
                return;
            }
            let mut body =
                vec![0u8; u32::from_be_bytes([0, length[1], length[2], length[3]]) as usize];
            if socket.read_exact(&mut body).await.is_err() {
                return;
            }
            let verified = verify_type3(&body, server_challenge, expected);
            let _ = socket
                .write_all(&reply_frame(if verified { status } else { 0xC000_006D }, 1))
                .await;
        });
        addr
    }

    fn reply_frame(status: u32, session_id: u64) -> Vec<u8> {
        let mut m = vec![0xFE, b'S', b'M', b'B'];
        m.extend(64u16.to_le_bytes());
        m.extend([0u8; 2]);
        m.extend(status.to_le_bytes());
        m.extend(1u16.to_le_bytes()); // command SESSION_SETUP
        m.extend(1u16.to_le_bytes());
        m.extend([0u8; 4]);
        m.extend([0u8; 4]);
        m.extend([0u8; 4]);
        m.extend([0u8; 4]);
        m.extend(session_id.to_le_bytes());
        m.extend([0u8; 16]);
        let mut frame = vec![0];
        frame.extend(&(m.len() as u32).to_be_bytes()[1..]);
        frame.extend(m);
        frame
    }

    fn challenge_frame(server_challenge: [u8; 8]) -> Vec<u8> {
        let mut ntlm = b"NTLMSSP\0".to_vec();
        ntlm.extend(2u32.to_le_bytes());
        ntlm.extend([0u8; 8]);
        ntlm.extend(0xE208_8205u32.to_le_bytes());
        ntlm.extend(server_challenge);
        ntlm.extend([0u8; 16]);
        let mut message = vec![0xFE, b'S', b'M', b'B'];
        message.extend(64u16.to_le_bytes());
        message.extend([0u8; 2]);
        message.extend(0xC000_0016u32.to_le_bytes());
        message.extend(1u16.to_le_bytes());
        message.extend(1u16.to_le_bytes());
        message.extend([0u8; 12]);
        message.extend([0u8; 16]);
        message.extend(7u64.to_le_bytes()); // session id
        message.extend([0u8; 16]);
        message.extend(9u16.to_le_bytes());
        message.push(0);
        message.push(1);
        message.extend([0u8; 4]);
        message.extend([0u8; 4]);
        message.extend(72u16.to_le_bytes());
        message.extend((ntlm.len() as u16).to_le_bytes());
        message.extend([0u8; 8]);
        message.extend(ntlm);
        let mut frame = vec![0];
        frame.extend(&(message.len() as u32).to_be_bytes()[1..]);
        frame.extend(message);
        frame
    }

    /// Extracts the Type 3 out of the security buffer and checks its proof.
    fn verify_type3(
        frame: &[u8],
        server_challenge: [u8; 8],
        (user, domain, password): (&str, &str, &str),
    ) -> bool {
        let body = &frame[4..];
        let at = match body.windows(8).position(|w| w == b"NTLMSSP\0") {
            Some(at) => at,
            None => return false,
        };
        let type3 = &body[at..];
        let read = |off: usize| -> (usize, usize) {
            let len = u16::from_le_bytes(type3[off..off + 2].try_into().unwrap()) as usize;
            let at = u32::from_le_bytes(type3[off + 4..off + 8].try_into().unwrap()) as usize;
            (len, at)
        };
        let (nt_len, nt_at) = read(20);
        let (domain_len, _domain_at) = read(28);
        let (user_len, _user_at) = read(36);
        if domain_len != domain.encode_utf16().count() * 2
            || user_len != user.encode_utf16().count() * 2
        {
            return false;
        }
        let response = &type3[nt_at..nt_at + nt_len];
        let v2 = crate::auth::ntlm::v2_hash(user, domain, password);
        let mut input = server_challenge.to_vec();
        input.extend_from_slice(&response[16..]);
        crate::auth::ntlm::hmac_md5(&v2, &input).as_slice() == &response[..16]
    }

    #[tokio::test]
    async fn a_correct_credential_is_accepted_by_a_mock_server() {
        let addr = server(0, ("alice", "CORP", "Password123")).await;
        let target = Target {
            host: "127.0.0.1".into(),
            port: addr.port(),
        };
        let gate = Gate::unlimited();
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::SmbLogin));
        let login = login(
            &target,
            "alice",
            "CORP",
            &Secret::new("Password123"),
            Duration::from_secs(5),
            &gate,
            &permit(&mut cx),
        )
        .await;
        assert_eq!(login, Login::Success, "{login:?}");
        assert!(login.describe().contains("valid"));
    }

    #[tokio::test]
    async fn a_wrong_password_fails_the_servers_check() {
        let addr = server(0, ("alice", "CORP", "Password123")).await;
        let target = Target {
            host: "127.0.0.1".into(),
            port: addr.port(),
        };
        let gate = Gate::unlimited();
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::SmbLogin));
        let login = login(
            &target,
            "alice",
            "CORP",
            &Secret::new("wrong"),
            Duration::from_secs(5),
            &gate,
            &permit(&mut cx),
        )
        .await;
        // The mock answers with the status the client should map; here the server would refuse.
        assert_eq!(login, Login::LogonFailure, "{login:?}");
    }

    #[tokio::test]
    async fn a_locked_account_is_named_and_never_retried() {
        let addr = server(0xC000_0234, ("alice", "CORP", "Password123")).await;
        let target = Target {
            host: "127.0.0.1".into(),
            port: addr.port(),
        };
        let gate = Gate::unlimited();
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::SmbLogin));
        let login = login(
            &target,
            "alice",
            "CORP",
            &Secret::new("Password123"),
            Duration::from_secs(5),
            &gate,
            &permit(&mut cx),
        )
        .await;
        assert_eq!(login, Login::AccountLocked, "{login:?}");
        assert!(login.describe().contains("stop spraying"));
    }

    #[test]
    fn a_login_is_an_elicitation() {
        assert_eq!(class(), crate::policy::Hazard::Elicit);
    }
}
