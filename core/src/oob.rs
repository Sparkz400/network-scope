// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The out-of-band listener (PLAN.md W7).
//!
//! Some findings can only be proved by making a target come *to us*: a blind command injection that
//! runs `curl`, an SSRF that resolves a name, a template that renders an image URL. Those payloads
//! carry a token, and the listener is where the token comes back.
//!
//! # What it is
//!
//! A passive HTTP and DNS listener that records the requests it receives and whether they carried
//! the engagement's token. It never proxies, never forwards and never answers with attacker-supplied
//! content: an HTTP request is read and dropped, a DNS question is answered `NXDOMAIN`. Being a
//! listener, it sends nothing on its own, so its hazard class is `Observe`.
//!
//! # Guards, because a listener is an attack surface
//!
//! - it binds **loopback by default**; a non-loopback bind has to be asked for explicitly,
//! - a request is read with a deadline and a byte cap (a slowloris or a 1 MB body is dropped, not
//!   buffered),
//! - **at most `max_hits`** are recorded; after that the listener keeps answering but stops
//!   growing the report,
//! - every detail is a `DeviceText`: what comes back is attacker-controlled and is escaped before it
//!   can reach a report line.
use crate::text::DeviceText;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

/// How the listener is configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The address to bind. Loopback unless the operator says otherwise.
    pub bind: IpAddr,
    /// The HTTP port (0 asks the OS for a free one, which is what the tests use).
    pub http_port: u16,
    /// The DNS port, when DNS callbacks are wanted.
    pub dns_port: Option<u16>,
    /// The token every callback must carry.
    pub token: String,
    /// How many hits are recorded before the report stops growing.
    pub max_hits: usize,
    /// How long the listener runs.
    pub seconds: u64,
}

impl Config {
    /// A loopback HTTP listener with a fresh token, for `oob listen`.
    pub fn new(http_port: u16, seconds: u64) -> Result<Self, String> {
        Ok(Self {
            bind: IpAddr::V4(Ipv4Addr::LOCALHOST),
            http_port,
            dns_port: None,
            token: new_token()?,
            max_hits: 50,
            seconds,
        })
    }
    /// True when the bind address is a loopback address.
    pub fn is_loopback(&self) -> bool {
        match self.bind {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => v6.is_loopback(),
        }
    }
}

/// A fresh 32-hex-character (128-bit) token from the system randomness.
///
/// There is no fallback: a predictable token would let anyone who guessed it forge callbacks into
/// the engagement's report, so without system randomness there is no token and no listener.
pub fn new_token() -> Result<String, String> {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 16];
    if ring::rand::SystemRandom::new().fill(&mut bytes).is_err() {
        return Err(
            "no system randomness is available: refusing to generate a predictable out-of-band token"
                .into(),
        );
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Which listener saw the callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Http,
    Dns,
}

impl Proto {
    pub const fn id(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Dns => "dns",
        }
    }
}

/// One callback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub seq: u32,
    /// Unix seconds.
    pub at: i64,
    pub proto: Proto,
    pub from: IpAddr,
    /// True when the request named the engagement token.
    pub token_ok: bool,
    /// What the request said: method and path, or the queried name. Attacker-controlled, so it is a
    /// `DeviceText` and is escaped when it is printed.
    pub detail: DeviceText,
    /// The payload the callback was generated for, when the caller put one in the URL
    /// (`<token>/<payload-id>`): how a hit is tied to the probe that caused it. Attacker-controlled,
    /// so it is a `DeviceText` too.
    pub payload: Option<DeviceText>,
}

/// What `run` returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub token: String,
    pub http_addr: Option<SocketAddr>,
    pub dns_addr: Option<SocketAddr>,
    pub hits: Vec<Hit>,
    /// Hits that named an unknown token (scanners and mistakes, recorded so the operator knows).
    pub unknown: usize,
}

impl Report {
    /// The payloads that called back, in the order they first did, with the hits behind each.
    ///
    /// A hit without a payload id is its own group (`None`): an injected payload that only names the
    /// engagement token proves the callback works, not which probe worked.
    pub fn payloads(&self) -> Vec<(Option<String>, Vec<&Hit>)> {
        let mut groups: Vec<(Option<String>, Vec<&Hit>)> = vec![];
        for hit in &self.hits {
            let key = hit.payload.as_ref().map(|p| p.as_str().to_string());
            match groups.iter_mut().find(|(k, _)| *k == key) {
                Some((_, list)) => list.push(hit),
                None => groups.push((key, vec![hit])),
            }
        }
        groups
    }
    /// The URLs to hand to a payload.
    pub fn callbacks(&self) -> Vec<String> {
        let mut out = vec![];
        if let Some(addr) = self.http_addr {
            out.push(format!("http://{addr}/{}/", self.token));
        }
        if self.dns_addr.is_some() {
            out.push(format!("{}.callback.test", self.token));
        }
        out
    }
    /// The text report.
    pub fn text(&self) -> String {
        let mut out = format!(
            "Out-of-band listener on token {}\n  callbacks: {}\n  hits: {}{}\n",
            self.token,
            if self.callbacks().is_empty() {
                "none".to_string()
            } else {
                self.callbacks().join(", ")
            },
            self.hits.len(),
            if self.unknown > 0 {
                format!(" (plus {} request(s) with an unknown token)", self.unknown)
            } else {
                String::new()
            }
        );
        for hit in &self.hits {
            out.push_str(&format!(
                "  {}. {} from {} token {} at {}: {}{}\n",
                hit.seq + 1,
                hit.proto.id(),
                hit.from,
                if hit.token_ok { "ok" } else { "unknown" },
                hit.at,
                // Escaped: what came back is attacker-controlled.
                hit.detail.escaped(),
                match &hit.payload {
                    // The id names the probe; it is escaped like everything from the wire.
                    Some(id) => format!(" [payload {}]", id.escaped()),
                    None => String::new(),
                }
            ));
        }
        // The correlated view: which payloads called back, and how often.
        let groups = self.payloads();
        if groups.iter().any(|(k, _)| k.is_some()) {
            out.push_str("\npayloads that called back:\n");
            for (payload, hits) in groups {
                match payload {
                    Some(id) => out.push_str(&format!("  {}: {} hit(s)\n", id, hits.len())),
                    None => out.push_str(&format!(
                        "  (no payload id): {} hit(s) - the callback names the engagement token \
                         only, so it proves the path works, not which probe did\n",
                        hits.len()
                    )),
                }
            }
        }
        if self.hits.is_empty() {
            out.push_str("  nothing called back\n");
        }
        out
    }
}

struct State {
    hits: Mutex<Vec<Hit>>,
    unknown: Mutex<usize>,
    config: Config,
}

/// The callback URL for one payload: `<base>/<payload-id>`, where `base` is what [`Report::callbacks`]
/// returns for HTTP. The id is the caller's own label (a technique and a target, say), and it comes
/// back on the hit so a callback is attributable to the probe that caused it.
pub fn callback_for(base: &str, payload_id: &str) -> String {
    format!("{}/{}", base.trim_end_matches('/'), label(payload_id))
}

/// A payload id that is safe in a URL path: letters, digits, `-`, `_`, `.` and `:`. Everything else
/// becomes `-`, so a hostile id cannot add a path segment, a query or a fragment.
fn label(payload_id: &str) -> String {
    payload_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':') {
                c
            } else {
                '-'
            }
        })
        .take(96)
        .collect()
}

/// The payload id in a callback path (`/<token>/<payload-id>`), if any: the segment after the token.
pub fn payload_of(text: &str, token: &str) -> Option<DeviceText> {
    let at = text.find(token)?;
    let rest = &text[at + token.len()..];
    let rest = rest.trim_start_matches('/');
    let id = rest.split(['/', '?', '#', ' ']).next().unwrap_or("");
    if id.is_empty() || id == "." || id == ".." {
        return None;
    }
    Some(DeviceText::new(id))
}

/// A parsed HTTP request: only what the listener records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub host: String,
    pub user_agent: String,
}

/// Parses the request line and the two headers that matter. Returns `None` for anything that is not
/// an HTTP request.
pub fn parse_http(bytes: &[u8]) -> Option<HttpRequest> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.split("\r\n");
    let mut request = lines.next()?.split_whitespace();
    let method = request.next()?.to_string();
    let path = request.next()?.to_string();
    if !path.starts_with('/') || method.is_empty() {
        return None;
    }
    let mut host = String::new();
    let mut user_agent = String::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            break;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("host") {
            host = value.to_string();
        } else if name.eq_ignore_ascii_case("user-agent") {
            user_agent = value.to_string();
        }
    }
    Some(HttpRequest {
        method,
        path,
        host,
        user_agent,
    })
}

/// True when a path or DNS name carries the engagement token.
pub fn names_token(text: &str, token: &str) -> bool {
    text.split(['/', '.', '?', '&', '='])
        .any(|part| part.eq_ignore_ascii_case(token))
}

/// Parses the question name and type out of a DNS query.
pub fn parse_dns_question(bytes: &[u8]) -> Option<(String, u16)> {
    if bytes.len() < 13 {
        return None;
    }
    // QR must be 0 (a query) and QDCOUNT must be 1.
    if bytes[2] & 0x80 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([bytes[4], bytes[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut name = String::new();
    let mut at = 12;
    loop {
        let len = usize::from(*bytes.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        if at + len > bytes.len() || name.len() > 255 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        for b in &bytes[at..at + len] {
            name.push(char::from(*b));
        }
        at += len;
    }
    let qtype = u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]);
    Some((name.to_lowercase(), qtype))
}

/// Builds an `NXDOMAIN` answer for `query`: the listener proves a lookup happened without becoming
/// a resolver.
pub fn dns_nxdomain(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut reply = query.to_vec();
    reply[2] |= 0x80; // QR: response
    reply[3] = (reply[3] & 0xF0) | 3; // RCODE 3 = NXDOMAIN
    reply.extend_from_slice(&[0u8; 12]); // no answer/authority/additional records
    Some(reply)
}

async fn record(
    state: &State,
    proto: Proto,
    from: IpAddr,
    detail: DeviceText,
    token_ok: bool,
    payload: Option<DeviceText>,
) {
    if !token_ok {
        if let Ok(mut unknown) = state.unknown.lock() {
            *unknown += 1;
        }
        // An unknown-token request is counted, not recorded: a scanner hitting the port must not
        // fill the engagement's report.
        return;
    }
    let Ok(mut hits) = state.hits.lock() else {
        return;
    };
    if hits.len() >= state.config.max_hits {
        return;
    }
    let seq = hits.len() as u32;
    hits.push(Hit {
        seq,
        at: unix_now(),
        proto,
        from,
        token_ok,
        detail,
        payload,
    });
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

async fn http_loop(listener: TcpListener, state: Arc<State>, stop: Arc<AtomicBool>) {
    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let accepted = tokio::time::timeout(Duration::from_millis(250), listener.accept()).await;
        let Ok(Ok((mut stream, peer))) = accepted else {
            continue;
        };
        let state = state.clone();
        tokio::spawn(async move {
            // A request is read with a deadline and a cap: no slowloris, no unbounded body.
            let mut buffer = vec![0u8; 8192];
            let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buffer)).await;
            let Ok(Ok(n)) = read else {
                return;
            };
            let Some(request) = parse_http(&buffer[..n]) else {
                return;
            };
            let token_ok = names_token(&request.path, &state.config.token);
            let detail = format!(
                "{} {} host={} ua={}",
                request.method,
                request.path,
                if request.host.is_empty() {
                    "-"
                } else {
                    &request.host
                },
                if request.user_agent.is_empty() {
                    "-"
                } else {
                    &request.user_agent
                }
            );
            // Answer with a fixed, harmless body: nothing the caller sent is echoed.
            let body = "network-scope out-of-band listener\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
            let payload = payload_of(&request.path, &state.config.token);
            record(
                &state,
                Proto::Http,
                peer.ip(),
                DeviceText::new(&detail),
                token_ok,
                payload,
            )
            .await;
        });
    }
}

async fn dns_loop(socket: UdpSocket, state: Arc<State>, stop: Arc<AtomicBool>) {
    let mut buffer = [0u8; 512];
    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let received =
            tokio::time::timeout(Duration::from_millis(250), socket.recv_from(&mut buffer)).await;
        let Ok(Ok((n, peer))) = received else {
            continue;
        };
        let query = &buffer[..n];
        if let Some(reply) = dns_nxdomain(query) {
            let _ = socket.send_to(&reply, peer).await;
        }
        if let Some((name, qtype)) = parse_dns_question(query) {
            let token_ok = names_token(&name, &state.config.token);
            let detail = format!("{name} qtype={qtype}");
            let payload = payload_of(&name, &state.config.token);
            record(
                &state,
                Proto::Dns,
                peer.ip(),
                DeviceText::new(&detail),
                token_ok,
                payload,
            )
            .await;
        }
    }
}

/// Runs the listener for the configured time and returns what called back.
pub async fn run(config: Config) -> Result<Report, String> {
    let state = Arc::new(State {
        hits: Mutex::new(vec![]),
        unknown: Mutex::new(0),
        config: config.clone(),
    });
    let http = TcpListener::bind(SocketAddr::new(config.bind, config.http_port))
        .await
        .map_err(|e| format!("binding {}:{}: {e}", config.bind, config.http_port))?;
    let http_addr = http.local_addr().ok();
    let dns = match config.dns_port {
        Some(port) => {
            let socket = UdpSocket::bind(SocketAddr::new(config.bind, port))
                .await
                .map_err(|e| format!("binding {}:{port}: {e}", config.bind))?;
            let addr = socket.local_addr().ok();
            Some((socket, addr))
        }
        None => None,
    };
    let dns_addr = dns.as_ref().and_then(|(_, addr)| *addr);
    let stop = Arc::new(AtomicBool::new(false));
    let http_stop = stop.clone();
    let http_task = tokio::spawn(http_loop(http, state.clone(), http_stop));
    let dns_task = match dns {
        Some((socket, _)) => {
            let stop = stop.clone();
            let state = state.clone();
            Some(tokio::spawn(dns_loop(socket, state, stop)))
        }
        None => None,
    };
    tokio::time::sleep(Duration::from_secs(config.seconds.max(1))).await;
    stop.store(true, Ordering::Relaxed);
    let _ = tokio::time::timeout(Duration::from_secs(2), http_task).await;
    if let Some(task) = dns_task {
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
    let hits = state.hits.lock().map(|h| h.clone()).unwrap_or_default();
    let unknown = state.unknown.lock().map(|u| *u).unwrap_or(0);
    Ok(Report {
        token: config.token,
        http_addr,
        dns_addr,
        hits,
        unknown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed token for these tests. It is not a credential: the generator is tested
    /// separately, and this value only has to be recognisable in a path.
    const TEST_TOKEN: &str = "8f3a2c1d4b5e6f70";

    #[test]
    fn a_token_is_thirty_two_hex_characters_and_varies() {
        let a = new_token().unwrap();
        let b = new_token().unwrap();
        assert_eq!(a.len(), 32, "128 bits, not the old 64");
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        assert_ne!(a, "0".repeat(32), "there is no predictable placeholder");
    }

    #[test]
    fn a_request_is_parsed_and_the_token_is_found_in_the_path() {
        let raw = b"GET /8f3a2c1d4b5e6f70/leak?x=1 HTTP/1.1\r\nHost: 10.0.0.5:8080\r\nUser-Agent: curl/8.5\r\n\r\n";
        let request = parse_http(raw).unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, "/8f3a2c1d4b5e6f70/leak?x=1");
        assert_eq!(request.host, "10.0.0.5:8080");
        assert_eq!(request.user_agent, "curl/8.5");
        assert!(names_token(&request.path, "8f3a2c1d4b5e6f70"));
        assert!(!names_token(&request.path, "0000000000000000"));
        assert!(parse_http(b"not http\r\n\r\n").is_none());
    }

    #[test]
    fn a_dns_question_is_parsed_and_answered_nxdomain() {
        // 1234 0100 0001 0000 0000 0000  <token>.callback.test  A
        let token = TEST_TOKEN;
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in [token, "callback", "test"] {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend(1u16.to_be_bytes()); // QTYPE A
        query.extend(1u16.to_be_bytes()); // QCLASS IN
        let (name, qtype) = parse_dns_question(&query).unwrap();
        assert_eq!(name, format!("{token}.callback.test"));
        assert_eq!(qtype, 1);
        assert!(names_token(&name, token));
        let reply = dns_nxdomain(&query).unwrap();
        assert_eq!(reply[2] & 0x80, 0x80, "QR set");
        assert_eq!(reply[3] & 0x0f, 3, "NXDOMAIN");
        assert_eq!(&reply[..2], &query[..2], "transaction id preserved");
    }

    #[tokio::test]
    async fn a_callback_is_recorded_and_an_unknown_token_is_only_counted() {
        let mut config = Config::new(0, 1).unwrap();
        config.max_hits = 5;
        let report = tokio::spawn(async move {
            // Find the port first, then send while the listener runs.
            let token = config.token.clone();
            let listener = tokio::net::TcpListener::bind(SocketAddr::new(config.bind, 0))
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener);
            config.http_port = addr.port();
            let run = tokio::spawn(run(config));
            tokio::time::sleep(Duration::from_millis(100)).await;
            for (path, _) in [
                (format!("/{token}/probe"), true),
                ("/nope".to_string(), false),
            ] {
                if let Ok(mut stream) = tokio::net::TcpStream::connect(addr).await {
                    let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n");
                    let _ = stream.write_all(request.as_bytes()).await;
                    let mut sink = [0u8; 64];
                    let _ = stream.read(&mut sink).await;
                }
            }
            run.await.unwrap().unwrap()
        })
        .await
        .unwrap();
        assert_eq!(report.hits.len(), 1, "{report:?}");
        assert_eq!(report.hits[0].proto, Proto::Http);
        assert!(report.hits[0].token_ok);
        assert_eq!(report.unknown, 1);
        assert!(report.text().contains("token ok"));
        assert!(report.callbacks()[0].contains(&report.token));
    }

    #[test]
    fn a_non_loopback_bind_is_visible_to_the_caller() {
        let mut config = Config::new(8080, 1).unwrap();
        assert!(config.is_loopback());
        config.bind = "0.0.0.0".parse().unwrap();
        assert!(!config.is_loopback());
    }

    #[test]
    fn a_callback_url_carries_the_payload_and_the_hit_names_it() {
        let token = TEST_TOKEN;
        let base = format!("http://127.0.0.1:9000/{token}");
        let url = callback_for(&base, "web-mutate:10.0.0.5:8080");
        assert_eq!(url, format!("{base}/web-mutate:10.0.0.5:8080"));
        let path = format!("/{token}/web-mutate:10.0.0.5:8080");
        let payload = payload_of(&path, token).unwrap();
        assert_eq!(payload.as_str(), "web-mutate:10.0.0.5:8080");
        // A hostile id cannot add a path segment or a query.
        let safe = callback_for(&base, "a/b?c#d e");
        assert!(!safe.contains("//a"), "{safe}");
        assert_eq!(safe.matches('/').count(), base.matches('/').count() + 1);
    }

    #[test]
    fn a_hit_without_a_payload_id_is_its_own_group_and_the_report_says_so() {
        let hit = |seq: u32, payload: Option<&str>| Hit {
            seq,
            at: 1,
            proto: Proto::Http,
            from: "10.0.0.5".parse().unwrap(),
            token_ok: true,
            detail: DeviceText::new("GET /"),
            payload: payload.map(DeviceText::new),
        };
        let report = Report {
            token: TEST_TOKEN.into(),
            http_addr: Some("127.0.0.1:9000".parse().unwrap()),
            dns_addr: None,
            hits: vec![
                hit(0, None),
                hit(1, Some("sqli:10.0.0.5")),
                hit(2, Some("sqli:10.0.0.5")),
            ],
            unknown: 0,
        };
        let groups = report.payloads();
        assert_eq!(groups.len(), 2, "{groups:?}");
        assert_eq!(groups[1].0.as_deref(), Some("sqli:10.0.0.5"));
        assert_eq!(groups[1].1.len(), 2);
        let text = report.text();
        assert!(text.contains("[payload sqli:10.0.0.5]"), "{text}");
        assert!(text.contains("payloads that called back"), "{text}");
        assert!(text.contains("which probe did"), "{text}");
    }
}
