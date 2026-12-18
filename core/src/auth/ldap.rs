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

/// Largest `LDAPMessage` this build will buffer, in bytes.
///
/// A BER length may legally name four gigabytes; a server (or a device in the path) that declares
/// one would otherwise make the client grow a buffer until memory runs out. A real bind response or
/// search entry is tiny, and 8 MiB leaves room for a large entry while keeping the bound hard.
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

/// Largest number of bytes this build reads across one connection, in bytes.
///
/// The per-message cap bounds one message; this bounds the whole conversation, so a server that
/// streams endless complete-but-useless messages cannot make the client accumulate them, either.
pub const MAX_CONNECTION_BYTES: usize = 32 * 1024 * 1024;

/// The refusal for a simple bind that would be unauthenticated (RFC 4513 §5.1.2).
///
/// A non-empty DN with an empty password is an *unauthenticated* bind, which many servers accept
/// without checking anything. Reporting that as a valid credential would be a false positive, so
/// the bind is refused before it is sent.
pub const EMPTY_PASSWORD: &str = "an empty password is an unauthenticated bind; refusing";

/// The outcome of one bind attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bind {
    /// The server accepted the credential.
    Success,
    /// The server rejected the credential (result code 49).
    InvalidCredentials,
    /// The account is locked out: AD reports it as result 49 with sub-code 775.
    AccountLocked,
    /// The server answered with another LDAP result code.
    Failed { code: u8, reason: &'static str },
    /// The conversation could not be completed.
    Error(String),
}

impl Bind {
    /// True for the answers that say something about the credential rather than the network.
    pub fn is_conclusive(&self) -> bool {
        matches!(
            self,
            Self::Success | Self::InvalidCredentials | Self::AccountLocked
        )
    }
    /// A sentence for the report. It never contains the password.
    pub fn describe(&self) -> String {
        match self {
            Self::Success => "the credential is valid".into(),
            Self::InvalidCredentials => {
                "the server rejected the credential (invalid credentials)".into()
            }
            Self::AccountLocked => {
                "the account is locked out (LDAP result 49, sub-code 775): stop spraying it".into()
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

/// The `diagnosticMessage` of a `BindResponse`, when the server sent one.
pub fn bind_diagnostic(message: &[u8]) -> Option<String> {
    let (body, _) = tlv(message, 0x30)?;
    let (_, first) = tlv(&body, 0x02)?;
    let (response, _) = tlv(&body[first..], 0x61)?;
    // resultCode, matchedDN, diagnosticMessage.
    let (_, after_code) = tlv(&response, 0x0a)?;
    let (_, after_matched) = tlv(&response[after_code..], 0x04)?;
    let (text, _) = tlv(&response[after_code + after_matched..], 0x04)?;
    Some(String::from_utf8_lossy(&text).to_string())
}

/// True when an AD bind response carries the sub-code for a locked account.
///
/// Active Directory returns LDAP result 49 for both a wrong password and a locked account and puts
/// the Windows sub-code in the diagnostic message (`data 775`). The result code alone cannot tell
/// the two apart, and the spray loop must stop on the second.
fn is_account_locked(message: &[u8]) -> bool {
    bind_diagnostic(message).is_some_and(|text| text.contains("data 775"))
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
    // RFC 4513 §5.1.2: a non-empty DN with an empty password is an unauthenticated bind. Servers
    // commonly accept it, so it must never be reported as a valid credential.
    if password.is_empty() && !name.is_empty() {
        return Bind::Error(EMPTY_PASSWORD.into());
    }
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
    let mut received = 0usize;
    loop {
        match next_message(&mut data) {
            Err(e) => return Bind::Error(e),
            Ok(Some(message)) => {
                if message_kind(&message) != Some(Kind::BindResponse) {
                    return Bind::Error(
                        "the server answered with something other than a bind response".into(),
                    );
                }
                let Some(code) = message_result_code(&message) else {
                    return Bind::Error("the bind response carried no result code".into());
                };
                return match code {
                    0 => Bind::Success,
                    49 if is_account_locked(&message) => Bind::AccountLocked,
                    49 => Bind::InvalidCredentials,
                    other => Bind::Failed {
                        code: other,
                        reason: result_name(other),
                    },
                };
            }
            Ok(None) => {}
        }
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, stream.read(&mut buffer)).await {
            Err(_) => return Bind::Error("the server did not answer the bind".into()),
            Ok(Err(e)) => return Bind::Error(format!("reading the answer failed: {e}")),
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                if let Err(e) = note_received(&mut received, n) {
                    return Bind::Error(e);
                }
                data.extend_from_slice(&buffer[..n]);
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

/// One directory entry: its object name and its attributes (keys lower-cased).
pub type Entry = (String, std::collections::BTreeMap<String, Vec<String>>);

/// The entries a search returned, and whether the server cut the answer at the size limit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub entries: Vec<Entry>,
    /// True when the server answered `sizeLimitExceeded` (LDAP result 4): the list is not complete.
    pub truncated: bool,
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
) -> Result<Vec<Entry>, String> {
    search_counted(
        target, base, filter, attributes, size_limit, creds, limit, gate, permit,
    )
    .await
    .and_then(|found| {
        // A caller that only gets a list cannot tell a short answer from a complete one, so a cut
        // answer is an error rather than a plausible-looking partial list.
        if found.truncated {
            Err(format!(
                "the directory cut the answer at the size limit ({size_limit}); the list is not \
                 complete"
            ))
        } else {
            Ok(found.entries)
        }
    })
}

/// [`search`], also reporting whether the server cut the answer at the size limit.
#[allow(clippy::too_many_arguments)]
pub async fn search_counted(
    target: &Target,
    base: &str,
    filter: &Filter,
    attributes: &[&str],
    size_limit: u32,
    creds: Option<(&str, &Secret)>,
    limit: Duration,
    gate: &Gate,
    permit: &Permit<'_, crate::authority::Elicit>,
) -> Result<Found, String> {
    // A credentialed search with an empty password would be an unauthenticated bind.
    if let Some((name, secret)) = creds
        && secret.is_empty()
        && !name.is_empty()
    {
        return Err(EMPTY_PASSWORD.into());
    }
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
    let mut received = 0usize;
    let code = read_until_message(&mut stream, &mut buffer, &mut received, deadline).await?;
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
    let mut truncated = false;
    loop {
        let message = match next_message(&mut buffer)? {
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
                        note_received(&mut received, n)?;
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
                if code == 4 {
                    // sizeLimitExceeded: the server returned its maximum and stopped. That is a
                    // complete answer to the query but not to the question, so the caller is told.
                    truncated = true;
                    break;
                }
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
    Ok(Found { entries, truncated })
}

/// Reads one complete LDAP message and returns its result code when it has one.
async fn read_until_message(
    stream: &mut tokio::net::TcpStream,
    buffer: &mut Vec<u8>,
    received: &mut usize,
    deadline: Instant,
) -> Result<Option<u8>, String> {
    loop {
        if let Some(message) = next_message(buffer)? {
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
            Ok(Ok(n)) => {
                note_received(received, n)?;
                buffer.extend_from_slice(&chunk[..n]);
            }
        }
    }
}

/// Counts bytes read on one connection and refuses to keep going past [`MAX_CONNECTION_BYTES`].
fn note_received(received: &mut usize, n: usize) -> Result<(), String> {
    *received = received.saturating_add(n);
    if *received > MAX_CONNECTION_BYTES {
        return Err(format!(
            "the server sent more than {} MiB on one connection; refusing to buffer more",
            MAX_CONNECTION_BYTES / (1024 * 1024)
        ));
    }
    Ok(())
}

/// The state of the BER length at the front of a message body.
enum Length {
    /// A length and the number of bytes its header took.
    Complete(usize, usize),
    /// The header itself has not all arrived.
    Short,
    /// The header cannot be a DER length (indefinite form, or more than four length bytes).
    Malformed,
}

/// Reads a BER length, distinguishing "not yet" from "never".
fn read_len_prefix(data: &[u8]) -> Length {
    let Some(first) = data.first().copied() else {
        return Length::Short;
    };
    if first & 0x80 == 0 {
        return Length::Complete(usize::from(first), 1);
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 {
        return Length::Malformed;
    }
    if data.len() < 1 + count {
        return Length::Short;
    }
    let mut len = 0usize;
    for b in &data[1..=count] {
        len = (len << 8) | usize::from(*b);
    }
    Length::Complete(len, 1 + count)
}

/// Removes the next complete top-level LDAP message from `buffer`.
///
/// `Ok(None)` means more bytes are needed. An error means the stream cannot be framed: a malformed
/// length header, or a declared length above [`MAX_MESSAGE_BYTES`], which is refused **before** any
/// buffer is grown for it.
fn next_message(buffer: &mut Vec<u8>) -> Result<Option<Vec<u8>>, String> {
    // Resynchronise in one pass. The old one-byte `remove(0)` was quadratic on a stream of junk; a
    // single `drain` of the non-SEQUENCE prefix keeps the work linear in the bytes read.
    if buffer.first().is_some_and(|b| *b != 0x30) {
        match buffer.iter().position(|b| *b == 0x30) {
            Some(at) => drop(buffer.drain(..at)),
            None => buffer.clear(),
        }
    }
    if buffer.len() < 2 {
        return Ok(None);
    }
    let (len, header) = match read_len_prefix(&buffer[1..]) {
        Length::Complete(len, header) => (len, header),
        Length::Short => return Ok(None),
        Length::Malformed => {
            buffer.clear();
            return Err("the LDAP message length is malformed".into());
        }
    };
    if len > MAX_MESSAGE_BYTES {
        // Do not grow the buffer: the declared body cannot fit within the cap.
        return Err(format!(
            "the server declared an LDAP message of {len} bytes, over the {}-byte cap; refusing it",
            MAX_MESSAGE_BYTES
        ));
    }
    let total = 1 + header + len;
    if buffer.len() < total {
        return Ok(None);
    }
    let message = buffer[..total].to_vec();
    buffer.drain(..total);
    Ok(Some(message))
}

/// Removes one complete top-level LDAP message from `buffer`, ignoring framing errors.
///
/// The send/receive paths use [`next_message`] so a malformed or oversized length is reported; this
/// wrapper remains for the splitter test.
#[cfg(test)]
pub(crate) fn take_message(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    next_message(buffer).ok().flatten()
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
    /// `(attribute=value)`: an equality match.
    Equal(&'static str, &'static str),
    /// `(!(filter))`: the filter does not match.
    Not(Box<Filter>),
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
        Filter::Equal(attribute, value) => {
            // Context tag [3] is `equalityMatch`, an AttributeValueAssertion:
            // SEQUENCE { attributeDesc OCTET STRING, assertionValue OCTET STRING }.
            let mut content = tlv_encode(0x04, attribute.as_bytes());
            content.extend(tlv_encode(0x04, value.as_bytes()));
            enc(0xa3, &content)
        }
        Filter::Not(inner) => {
            // Context tag [2] is the `not` choice, whose content is one filter.
            enc(0xa2, &encode_filter(inner))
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

    /// One `BindResponse` LDAPMessage with an optional diagnostic message.
    fn bind_response(code: u8, diagnostic: &str) -> Vec<u8> {
        let mut op = vec![0x0a, 0x01, code, 0x04, 0x00];
        assert!(diagnostic.len() < 0x80);
        op.extend([0x04, diagnostic.len() as u8]);
        op.extend(diagnostic.as_bytes());
        let mut message = vec![0x02, 0x01, 0x01, 0x61, op.len() as u8];
        message.extend(op);
        let mut out = vec![0x30, message.len() as u8];
        out.extend(message);
        out
    }

    /// A mock LDAP server that answers the first request with `response`.
    async fn server_bytes(response: Vec<u8>) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(&response).await;
            }
        });
        addr
    }

    /// A mock LDAP server: reads one BindRequest and answers with `code`.
    async fn server(code: u8) -> std::net::SocketAddr {
        server_bytes(bind_response(code, "")).await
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

    #[tokio::test]
    async fn an_empty_password_is_refused_before_anything_is_sent() {
        let gate = Gate::unlimited();
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::LdapBind));
        // Port 1 is closed: if the bind were attempted, the error would be a connection failure.
        let result = bind(
            &Target {
                host: "127.0.0.1".into(),
                port: 1,
            },
            "cn=alice,dc=corp,dc=local",
            &Secret::new(""),
            Duration::from_millis(200),
            &gate,
            &gate_and_permit(&mut cx),
        )
        .await;
        match result {
            Bind::Error(e) => assert_eq!(e, EMPTY_PASSWORD),
            other => panic!("expected the empty-password refusal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_anonymous_bind_is_not_an_empty_password_bind() {
        // An empty name with an empty password is the anonymous bind RFC 4513 allows; it must reach
        // the wire (and fail here only because the port is closed).
        let gate = Gate::unlimited();
        let mut cx = Cx::new(&gate, Lease::explicit(Technique::LdapBind));
        let result = bind(
            &Target {
                host: "127.0.0.1".into(),
                port: 1,
            },
            "",
            &Secret::new(""),
            Duration::from_millis(200),
            &gate,
            &gate_and_permit(&mut cx),
        )
        .await;
        match result {
            Bind::Error(e) => assert_ne!(e, EMPTY_PASSWORD, "{e}"),
            other => panic!("expected a connection error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_locked_account_is_named_from_the_ad_sub_code() {
        let diagnostic = "80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, \
                          data 775, v2580";
        let addr = server_bytes(bind_response(49, diagnostic)).await;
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
        assert_eq!(result, Bind::AccountLocked, "{result:?}");
        assert!(result.is_conclusive());
        assert!(result.describe().contains("locked out"), "{result:?}");
        // The same result code without the sub-code stays an invalid credential.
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
    }

    #[test]
    fn a_declared_length_above_the_cap_is_refused_before_it_is_buffered() {
        // 0x84 0xFF_FF_FF_FF: a four-byte length of 4 GiB, legally encodable in BER. It must be
        // refused from the header alone, without allocating the body it declares.
        let mut buffer = vec![0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF];
        let error = next_message(&mut buffer).unwrap_err();
        assert!(error.contains("cap"), "{error}");
        assert_eq!(buffer.len(), 6, "no space was allocated for the body");
        // The same for a length just over the cap.
        let mut buffer = vec![0x30, 0x84];
        buffer.extend(((MAX_MESSAGE_BYTES + 1) as u32).to_be_bytes());
        assert!(next_message(&mut buffer).is_err());
        assert_eq!(buffer.len(), 6);
    }

    #[test]
    fn a_malformed_length_header_is_an_error_not_an_endless_wait() {
        // Indefinite length (0x80) is BER, not DER, and cannot be framed.
        let mut buffer = vec![0x30, 0x80, 0x00];
        assert!(next_message(&mut buffer).is_err());
        // A five-byte length is not supported either.
        let mut buffer = vec![0x30, 0x85, 0, 0, 0, 0, 1];
        assert!(next_message(&mut buffer).is_err());
        // A short form length that has not arrived is incomplete, not malformed.
        let mut buffer = vec![0x30];
        assert!(next_message(&mut buffer).unwrap().is_none());
        let mut buffer = vec![0x30, 0x82, 0x01];
        assert!(next_message(&mut buffer).unwrap().is_none());
    }

    #[test]
    fn the_connection_budget_refuses_excessive_accumulation() {
        let mut received = MAX_CONNECTION_BYTES - 10;
        assert!(note_received(&mut received, 10).is_ok());
        let error = note_received(&mut received, 1).unwrap_err();
        assert!(error.contains("MiB"), "{error}");
        // Saturation cannot wrap the counter back under the cap.
        let mut received = usize::MAX - 1;
        assert!(note_received(&mut received, 10).is_err());
    }

    #[test]
    fn equality_and_not_filters_use_the_matching_context_tags() {
        let encoded = encode_filter(&Filter::Equal("objectClass", "user"));
        assert_eq!(encoded[0], 0xa3);
        assert!(encoded.windows(4).any(|w| w == b"user".as_slice()));
        let encoded = encode_filter(&Filter::Not(Box::new(Filter::Equal(
            "objectClass",
            "computer",
        ))));
        assert_eq!(encoded[0], 0xa2);
        assert_eq!(encoded[2], 0xa3, "the inner filter is the equality match");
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
