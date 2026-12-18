// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The web client (PLAN.md W6): HTTP/1.1 over TCP or TLS, with the guards a scan needs.
//!
//! This is the foundation the spider, the discovery pass and the oracles all sit on, so it is a
//! *client* and not a parser bolted onto the service detector. What it does:
//!
//! - one request and one response, with a deadline, a header cap and a body cap (a hostile server
//!   cannot make the scanner buffer gigabytes),
//! - `Content-Length`, chunked and read-to-close bodies,
//! - redirect following that re-checks the caller's scope predicate on **every** hop, so a redirect
//!   cannot walk the scan out of its target range,
//! - a cookie jar per client (a crawl needs a session),
//! - TLS with the platform verifier by default; `insecure` exists for the internal host with a
//!   self-signed certificate, and it is a documented choice, not a fallback.
//!
//! # What is not implemented
//!
//! **HTTP/2.** The client offers only `http/1.1` in ALPN and refuses a server that negotiates
//! anything else, rather than pretending. Most internal applications speak HTTP/1.1; the ones that
//! do not are reported as such. HTTP/2 needs HPACK (including the Huffman code) and is its own
//! increment.
use super::{
    cookies::Jar,
    url::{Scheme, Url},
};
use crate::{
    authority::{Observe, Permit},
    core::Gate,
    sendlog::PacketKind,
    wire,
};
use std::{
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};

/// How a fetch is bounded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub timeout: Duration,
    /// The largest body kept, in bytes.
    pub max_body: usize,
    /// The largest header block accepted, in bytes.
    pub max_headers: usize,
    /// Redirects to follow in `follow`.
    pub max_redirects: usize,
    /// Skip certificate verification (an explicit choice for internal self-signed hosts).
    pub insecure: bool,
    /// Send a fixed User-Agent instead of the default.
    pub user_agent: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(15),
            max_body: 2 << 20,
            max_headers: 64 << 10,
            max_redirects: 5,
            insecure: false,
            user_agent: None,
        }
    }
}

/// One request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

/// The methods this client is allowed to write into a request line.
pub const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"];

/// True when `name` is an RFC 7230 token, which is the only shape a header name may take.
fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            matches!(b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
                    | b'0'..=b'9'
                    | b'A'..=b'Z'
                    | b'a'..=b'z')
        })
}

/// Refuses a field value that carries a control byte: CR/LF there is request splitting.
fn check_value(name: &str, value: &str) -> Result<(), String> {
    if let Some(c) = value.chars().find(|c| c.is_ascii_control()) {
        return Err(format!(
            "the {name} value contains {c:?}: a control byte in a header value is a \
             request-splitting attempt and is refused"
        ));
    }
    Ok(())
}

/// Refuses a header name that is not a token, and a value with a control byte.
fn check_field(name: &str, value: &str) -> Result<(), String> {
    if !is_token(name) {
        return Err(format!(
            "{name:?} is not a valid header name (RFC 7230 token); refusing to write it into a \
             request"
        ));
    }
    check_value(name, value)
}

/// The last check before a request is formatted into bytes.
///
/// The request line and the header block are built by string formatting, so a CR/LF or a space that
/// slipped in from a link or a `Location` would write a second header or a second request. The URL
/// layer already refuses those bytes; this is the layer that owns the wire, so it checks what it is
/// about to write rather than trusting its caller.
fn validate_request(request: &Request) -> Result<(), String> {
    if !METHODS.contains(&request.method.as_str()) {
        return Err(format!(
            "{:?} is not a method this client sends ({}); refusing to write it into a request line",
            request.method,
            METHODS.join(", ")
        ));
    }
    if let Some(c) = request
        .url
        .request_target()
        .chars()
        .find(|c| c.is_ascii_control() || *c == ' ')
    {
        return Err(format!(
            "the request target contains {c:?}, a control character or a space; refusing to write \
             it into a request line"
        ));
    }
    if let Some(c) = request
        .url
        .host_header()
        .chars()
        .find(|c| c.is_ascii_control() || *c == ' ')
    {
        return Err(format!(
            "the Host value contains {c:?}, a control character or a space; refusing to write it \
             into a header"
        ));
    }
    for (name, value) in &request.headers {
        check_field(name, value)?;
    }
    Ok(())
}

impl Request {
    pub fn get(url: Url) -> Self {
        Self {
            method: "GET".into(),
            url,
            headers: vec![],
            body: None,
        }
    }
    pub fn post(url: Url, body: Vec<u8>) -> Self {
        Self {
            method: "POST".into(),
            url,
            headers: vec![(
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            )],
            body: Some(body),
        }
    }
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

/// One response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// True when the body was cut at `max_body`.
    pub truncated: bool,
    pub elapsed_ms: u64,
    pub tls: bool,
    /// The ALPN protocol the server agreed to, when it named one.
    pub alpn: Option<String>,
    /// The final URL after redirects.
    pub url: Url,
}

impl Response {
    /// The first header with this name, case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    /// True for 2xx.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
    /// A short line for a report.
    pub fn summary(&self) -> String {
        format!(
            "{} {} ({} bytes{}){}",
            self.status,
            self.reason,
            self.body.len(),
            if self.truncated { ", truncated" } else { "" },
            if self.tls { ", TLS" } else { "" }
        )
    }
}

/// A connection that may or may not be TLS.
enum Conn {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// A web client: options, a cookie jar, and the results of what it has fetched.
#[derive(Debug, Default)]
pub struct Client {
    pub options: Options,
    pub jar: Jar,
}

impl Client {
    pub fn new(options: Options) -> Self {
        Self {
            options,
            jar: Jar::default(),
        }
    }
    /// Fetches one request.
    pub async fn fetch<C>(
        &mut self,
        request: &Request,
        gate: &Gate,
        permit: &Permit<'_, C>,
    ) -> Result<Response, String>
    where
        C: crate::authority::Class,
    {
        // Nothing is connected, logged or written until the request is known to be one request.
        validate_request(request)?;
        let url = request.url.clone();
        let secure = url.scheme == Scheme::Https;
        // The headers this client generates come from options or the jar, which are not covered by
        // `validate_request`: check them before the socket is opened, not after.
        let agent = self.options.user_agent.clone().unwrap_or_else(|| {
            "NetworkScope/0.6 (+https://github.com/Sparkz400/network-scope)".into()
        });
        check_value("User-Agent", &agent)?;
        let cookie = self.jar.header(&url.host, &url.path, secure);
        if let Some(cookie) = &cookie {
            check_field("Cookie", cookie)?;
        }
        let started = Instant::now();
        let mut conn = connect(&url, self.options.timeout, gate).await?;
        let tls = self.tls(&mut conn, &url).await?;
        let negotiated_h2 = tls.clone().flatten().as_deref() == Some("h2");
        if negotiated_h2 {
            // HTTP/2: the same fields, as a header block instead of a request line.
            let mut fields: Vec<(String, String)> = vec![
                ("user-agent".into(), agent),
                ("accept".into(), "*/*".into()),
            ];
            if let Some(cookie) = cookie.clone() {
                fields.push(("cookie".into(), cookie));
            }
            for (name, value) in &request.headers {
                fields.push((name.to_lowercase(), value.clone()));
            }
            let refs: Vec<(&str, &str)> = fields
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect();
            // The pseudo-headers are formatted into the HPACK block just like the rest: check them
            // here, not only at the URL layer that produced them.
            check_value(":path", &url.request_target())?;
            check_value(":authority", &url.host_header())?;
            for (name, value) in &refs {
                check_field(name, value)?;
            }
            let body = request.body.clone().unwrap_or_default();
            gate.wait_for(PacketKind::HttpRequest, url.to_string())
                .await;
            // Only the head goes to the sent log, exactly as on the HTTP/1.1 path.
            if let Ok(ip) = url.host.parse::<IpAddr>() {
                let head = format!(
                    "{} {} HTTP/2 :authority: {}",
                    request.method,
                    url.request_target(),
                    url.host_header()
                );
                gate.log().capture(
                    std::net::SocketAddr::new(ip, url.port),
                    false,
                    true,
                    head.as_bytes(),
                    "web request (h2)",
                );
            }
            let reply = crate::web::h2::exchange(
                &mut conn,
                (
                    request.method.as_str(),
                    "https",
                    &url.host_header(),
                    &url.request_target(),
                    &refs,
                ),
                &body,
                self.options.max_body,
                self.options.max_headers,
                self.options.timeout,
                permit,
            )
            .await?;
            self.store_cookies(&url.host, &reply.headers);
            let _ = conn.shutdown().await;
            return Ok(Response {
                status: reply.status,
                reason: String::new(),
                headers: reply.headers,
                body: reply.body,
                truncated: reply.truncated,
                elapsed_ms: started.elapsed().as_millis() as u64,
                tls: true,
                alpn: tls.flatten(),
                url,
            });
        }
        let mut head = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            request.method,
            url.request_target(),
            url.host_header()
        );
        // Every header that reaches this buffer is checked, including the ones this client
        // generates itself: a cookie whose value carries a bare LF used to be appended after
        // `validate_request` and became a second header on the wire.
        check_value("User-Agent", &agent)?;
        head.push_str(&format!("User-Agent: {agent}\r\nAccept: */*\r\n"));
        if let Some(cookie) = &cookie {
            check_field("Cookie", cookie)?;
            head.push_str(&format!("Cookie: {cookie}\r\n"));
        }
        for (name, value) in &request.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        let body = request.body.clone().unwrap_or_default();
        if let Some(body) = &request.body {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("Connection: close\r\n\r\n");
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(&body);
        gate.wait_for(PacketKind::HttpRequest, url.to_string())
            .await;
        // Only the head goes to the sent log: a body may carry a form value the operator typed.
        if let Ok(ip) = url.host.parse::<IpAddr>() {
            let head_len = bytes.len() - body.len();
            gate.log().capture(
                std::net::SocketAddr::new(ip, url.port),
                false,
                true,
                &bytes[..head_len],
                "web request",
            );
        }
        if let Err(e) = wire::write_all(&mut conn, &bytes, permit).await {
            return Err(format!("sending the request failed: {e}"));
        }
        let (status, reason, headers, body, truncated) = read_response(
            &mut conn,
            self.options.max_headers,
            self.options.max_body,
            self.options.timeout,
        )
        .await?;
        self.store_cookies(&url.host, &headers);
        let _ = conn.shutdown().await;
        Ok(Response {
            status,
            reason,
            headers,
            body,
            truncated,
            elapsed_ms: started.elapsed().as_millis() as u64,
            tls: matches!(url.scheme, Scheme::Https),
            alpn: tls.flatten(),
            url,
        })
    }
    /// Stores every `Set-Cookie` a response carried, whichever protocol produced it.
    fn store_cookies(&mut self, host: &str, headers: &[(String, String)]) {
        let set_cookies: Vec<String> = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, value)| value.clone())
            .collect();
        if !set_cookies.is_empty() {
            self.jar.store(host, &set_cookies);
        }
    }
    /// Fetches `url` and follows redirects, re-checking `in_scope` on every hop.
    pub async fn follow(
        &mut self,
        url: &str,
        gate: &Gate,
        permit: &Permit<'_, Observe>,
        in_scope: &dyn Fn(&Url) -> bool,
    ) -> Result<Response, String> {
        let mut url = Url::parse(url)?;
        let mut hops = 0;
        loop {
            if !in_scope(&url) {
                return Err(format!(
                    "{url} is outside the scan's scope; the redirect was not followed"
                ));
            }
            let response = self.fetch(&Request::get(url.clone()), gate, permit).await?;
            let Some(location) = response.header("location") else {
                return Ok(response);
            };
            if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                return Ok(response);
            }
            // `--no-follow`: the 3xx response *is* the answer the operator asked for, so it is
            // returned rather than turned into "max_redirects was 0" error.
            if self.options.max_redirects == 0 {
                return Ok(response);
            }
            if hops >= self.options.max_redirects {
                return Err(format!(
                    "more than {} redirects starting at {url}; stopped",
                    self.options.max_redirects
                ));
            }
            hops += 1;
            url = url.join(location)?;
        }
    }
    /// Wraps the connection in TLS when the scheme is `https`.
    async fn tls(&self, conn: &mut Conn, url: &Url) -> Result<Option<Option<String>>, String> {
        if url.scheme != Scheme::Https {
            return Ok(None);
        }
        let Conn::Plain(tcp) = std::mem::replace(conn, Conn::Plain(dummy_stream()?)) else {
            return Err("the connection is already encrypted".into());
        };
        let config = self.tls_config(&url.host)?;
        let server_name = rustls::pki_types::ServerName::try_from(url.host.clone())
            .map_err(|_| format!("{} is not a valid TLS server name", url.host))?;
        let stream = tokio::time::timeout(
            self.options.timeout,
            tokio_rustls::TlsConnector::from(std::sync::Arc::new(config)).connect(server_name, tcp),
        )
        .await
        .map_err(|_| "the TLS handshake timed out".to_string())?
        .map_err(|e| format!("the TLS handshake failed: {e}"))?;
        let alpn = stream
            .get_ref()
            .1
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).to_string());
        if let Some(protocol) = &alpn
            && protocol != "http/1.1"
            && protocol != "h2"
        {
            return Err(format!(
                "the server negotiated {protocol}, which this build does not speak (HTTP/1.1 and h2)"
            ));
        }
        *conn = Conn::Tls(Box::new(stream));
        Ok(Some(alpn))
    }
    fn tls_config(&self, host: &str) -> Result<rustls::ClientConfig, String> {
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?;
        let mut config = if self.options.insecure {
            builder
                .dangerous()
                .with_custom_certificate_verifier(std::sync::Arc::new(NoVerify(provider)))
                .with_no_client_auth()
        } else {
            let verifier = rustls_platform_verifier::Verifier::new(provider)
                .map_err(|e| format!("no platform certificate store for {host}: {e}"))?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(std::sync::Arc::new(verifier))
                .with_no_client_auth()
        };
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(config)
    }
}

/// A placeholder stream used only when moving the real one out of the enum.
fn dummy_stream() -> Result<TcpStream, String> {
    // A connected socket to a port that is never used is the cheapest way to keep the enum shape
    // without `unsafe`; it is replaced immediately.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let stream =
        TcpStream::from_std(std::net::TcpStream::connect(addr).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    drop(listener);
    Ok(stream)
}

/// Certificate verifier used only with `insecure`.
#[derive(Debug)]
struct NoVerify(std::sync::Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

async fn connect(url: &Url, timeout: Duration, gate: &Gate) -> Result<Conn, String> {
    let address = format!("{}:{}", url.host, url.port);
    let tcp = match gate.route() {
        None => match tokio::time::timeout(timeout, TcpStream::connect(address.as_str())).await {
            Err(_) => return Err(format!("connecting to {address} timed out")),
            Ok(Err(e)) => return Err(format!("connecting to {address}: {e}")),
            Ok(Ok(stream)) => stream,
        },
        Some(route) => {
            let permit = gate
                .authorize::<crate::authority::Traverse>(crate::policy::Technique::SocksPivot)
                .map_err(|d| d.explain())?;
            crate::transport::dial(route, &address, timeout, &permit).await?
        }
    };
    Ok(Conn::Plain(tcp))
}

/// Reads status line, headers and body.
async fn read_response(
    conn: &mut Conn,
    max_headers: usize,
    max_body: usize,
    timeout: Duration,
) -> Result<(u16, String, Vec<(String, String)>, Vec<u8>, bool), String> {
    let deadline = Instant::now() + timeout;
    let mut buffer = Vec::with_capacity(4096);
    // Read until the header block is complete.
    let head_end = loop {
        if let Some(at) = find(&buffer, b"\r\n\r\n") {
            break at + 4;
        }
        if buffer.len() > max_headers {
            return Err(format!("the response headers exceeded {max_headers} bytes"));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("the response headers timed out".into());
        }
        let mut chunk = [0u8; 4096];
        match tokio::time::timeout(left, conn.read(&mut chunk)).await {
            Err(_) => return Err("the response headers timed out".into()),
            Ok(Err(e)) => return Err(format!("reading the response failed: {e}")),
            Ok(Ok(0)) => return Err("the server closed before a complete response".into()),
            Ok(Ok(n)) => buffer.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(format!(
            "the server answered {version}, which is not HTTP/1.x"
        ));
    }
    let status: u16 = parts
        .next()
        .unwrap_or_default()
        .parse()
        .map_err(|_| format!("the status code in {status_line:?} is not a number"))?;
    let reason = parts.next().unwrap_or("").to_string();
    let mut headers = vec![];
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    let leftover = buffer[head_end..].to_vec();
    let chunked = headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let content_length = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok());
    // Completeness is tracked, not assumed: a body that ended at EOF, at the deadline or at the cap
    // is not a complete body, and a short read must never be reported as one.
    let (mut decoded, complete) = if chunked {
        read_chunked(conn, leftover, max_body.saturating_add(64 << 10), deadline).await
    } else if let Some(len) = content_length {
        let (mut data, reached) = read_until(conn, leftover, len, max_body, deadline).await;
        // More arrived than the length asked for: the rest belongs to a pipelined response.
        data.truncate(len.min(data.len()));
        (data, reached)
    } else {
        // Read to close: EOF *is* the terminator, so only the cap or the deadline makes it short.
        let (data, stopped) =
            read_to_end(conn, leftover, max_body.saturating_add(1), deadline).await;
        (data, !stopped)
    };
    let mut truncated = !complete;
    if decoded.len() > max_body {
        decoded.truncate(max_body);
        truncated = true;
    }
    Ok((status, reason, headers, decoded, truncated))
}

/// Reads until `data` holds `want` bytes (or the cap, or EOF, or the deadline).
///
/// Returns the bytes read and whether `want` was reached; the caller needs the second half to tell a
/// complete body from one the server cut short.
async fn read_until(
    conn: &mut Conn,
    mut data: Vec<u8>,
    want: usize,
    cap: usize,
    deadline: Instant,
) -> (Vec<u8>, bool) {
    let target = want.min(cap.saturating_add(1));
    let mut chunk = [0u8; 8192];
    while data.len() < target {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, conn.read(&mut chunk)).await {
            Err(_) | Ok(Err(_)) | Ok(Ok(0)) => break,
            Ok(Ok(n)) => data.extend_from_slice(&chunk[..n]),
        }
    }
    let complete = data.len() >= want;
    (data, complete)
}

/// Reads until EOF (or the byte cap, or the deadline).
///
/// The flag is true when the read was *stopped* (cap or deadline or an error) rather than ended by
/// the peer closing its side, which is the only normal termination a read-to-close body has.
async fn read_to_end(
    conn: &mut Conn,
    mut data: Vec<u8>,
    cap: usize,
    deadline: Instant,
) -> (Vec<u8>, bool) {
    let mut chunk = [0u8; 8192];
    loop {
        if data.len() > cap {
            return (data, true);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return (data, true);
        }
        match tokio::time::timeout(left, conn.read(&mut chunk)).await {
            Err(_) | Ok(Err(_)) => return (data, true),
            Ok(Ok(0)) => return (data, false),
            Ok(Ok(n)) => data.extend_from_slice(&chunk[..n]),
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Reads and decodes a chunked body, stopping as soon as the terminating 0-size chunk arrives.
///
/// The flag is false when the terminator was not seen: EOF, the cap, a malformed chunk and the
/// deadline all leave the body short, and the caller must report it as truncated. Stopping at the
/// terminator matters because a peer that ignores `Connection: close` would otherwise keep the read
/// waiting for a close that never comes — and a body that did finish would be misreported as short.
async fn read_chunked(
    conn: &mut Conn,
    leftover: Vec<u8>,
    cap: usize,
    deadline: Instant,
) -> (Vec<u8>, bool) {
    let mut decoder = Chunked::default();
    let mut raw = leftover.len();
    let mut complete = decoder.feed(&leftover);
    let mut chunk = [0u8; 8192];
    loop {
        if complete {
            return (decoder.out, true);
        }
        if decoder.broken || raw > cap {
            return (decoder.out, false);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return (decoder.out, false);
        }
        match tokio::time::timeout(left, conn.read(&mut chunk)).await {
            Err(_) | Ok(Err(_)) | Ok(Ok(0)) => return (decoder.out, false),
            Ok(Ok(n)) => {
                raw += n;
                complete = decoder.feed(&chunk[..n]);
            }
        }
    }
}

/// The incremental chunked decoder behind [`read_chunked`].
#[derive(Default)]
struct Chunked {
    /// The decoded body so far.
    out: Vec<u8>,
    /// Raw bytes from the current chunk header on: everything before it was decoded and dropped.
    pending: Vec<u8>,
    /// A malformed chunk size: nothing after it can be decoded.
    broken: bool,
    /// The terminating 0-size chunk was seen.
    done: bool,
}

impl Chunked {
    /// Consumes what it can of `data`. True when the terminating 0-size chunk has been seen.
    fn feed(&mut self, data: &[u8]) -> bool {
        if self.done {
            return true;
        }
        if self.broken {
            return false;
        }
        self.pending.extend_from_slice(data);
        let mut at = 0usize;
        while let Some(line_end) = find(&self.pending[at..], b"\r\n").map(|i| at + i) {
            let size_text = String::from_utf8_lossy(&self.pending[at..line_end]).to_string();
            let size_text = size_text.split(';').next().unwrap_or("").trim().to_string();
            let Ok(size) = usize::from_str_radix(&size_text, 16) else {
                self.broken = true;
                break;
            };
            let body_start = line_end + 2;
            if size == 0 {
                self.done = true;
                at = body_start;
                break;
            }
            let Some(body_end) = body_start.checked_add(size) else {
                self.broken = true;
                break;
            };
            if self.pending.len() < body_end {
                break;
            }
            self.out
                .extend_from_slice(&self.pending[body_start..body_end]);
            at = if self.pending[body_end..].starts_with(b"\r\n") {
                body_end + 2
            } else {
                body_end
            };
        }
        if at > 0 {
            self.pending.drain(..at);
        }
        self.done || self.broken
    }
}

/// Decodes a complete chunked buffer; the flag reports whether its terminator was there.
#[cfg(test)]
fn decode_chunked(data: &[u8]) -> (Vec<u8>, bool) {
    let mut decoder = Chunked::default();
    decoder.feed(data);
    (decoder.out, decoder.done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::{Cx, Lease};
    use crate::policy::Technique;
    use tokio::net::TcpListener;

    fn gate() -> Gate {
        Gate::unlimited()
    }

    #[test]
    fn the_client_offers_h2_before_http_1_1() {
        let client = Client::new(Options::default());
        let config = client.tls_config("example.com").unwrap();
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            "the server should be able to pick h2, with HTTP/1.1 as the fallback"
        );
    }

    fn permit<'a>(cx: &'a mut Cx<'_>) -> Permit<'a, Observe> {
        cx.authorize::<Observe>(Technique::Http)
            .expect("an observe lease covers a GET")
    }

    /// A one-shot HTTP server that answers with `response`.
    async fn serve(response: &'static str) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        addr
    }

    fn client() -> Client {
        Client::new(Options::default())
    }

    #[tokio::test]
    async fn a_get_returns_status_headers_and_body() {
        let addr =
            serve("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello")
                .await;
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let url = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let response = client()
            .fetch(&Request::get(url), &gate, &permit(&mut cx))
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.reason, "OK");
        assert_eq!(response.header("content-type"), Some("text/plain"));
        assert_eq!(response.body, b"hello");
        assert!(response.is_success());
        assert!(!response.truncated);
        assert!(response.elapsed_ms < 5_000);
    }

    #[tokio::test]
    async fn a_chunked_body_is_decoded() {
        let addr = serve(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        )
        .await;
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let url = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let response = client()
            .fetch(&Request::get(url), &gate, &permit(&mut cx))
            .await
            .unwrap();
        assert_eq!(response.body, b"hello world");
    }

    #[tokio::test]
    async fn a_body_bigger_than_the_cap_is_truncated_and_flagged() {
        let big = "x".repeat(1000);
        let response_text: &'static str = Box::leak(
            format!("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n{big}").into_boxed_str(),
        );
        let addr = serve(response_text).await;
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let url = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let mut client = client();
        client.options.max_body = 100;
        let response = client
            .fetch(&Request::get(url), &gate, &permit(&mut cx))
            .await
            .unwrap();
        assert_eq!(response.body.len(), 100);
        assert!(response.truncated);
    }

    #[tokio::test]
    async fn a_non_http_answer_is_an_error_not_a_panic() {
        let addr = serve("SSH-2.0-OpenSSH\r\n\r\n").await;
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let url = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let err = client()
            .fetch(&Request::get(url), &gate, &permit(&mut cx))
            .await
            .unwrap_err();
        assert!(err.contains("not HTTP/1.x"), "{err}");
    }

    #[tokio::test]
    async fn cookies_are_stored_and_sent_back_on_the_next_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            // First response sets a cookie; second request must carry it.
            let Ok((mut first, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            let _ = first.read(&mut buf).await;
            let _ = first
                .write_all(b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc; Path=/\r\nContent-Length: 2\r\n\r\nok")
                .await;
            let Ok((mut second, _)) = listener.accept().await else {
                return;
            };
            let n = second.read(&mut buf).await.unwrap_or(0);
            let seen = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = if seen.contains("Cookie: sid=abc") {
                "yes"
            } else {
                "no"
            };
            let _ = second
                .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{body}").as_bytes())
                .await;
        });
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let url = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let mut client = client();
        client
            .fetch(&Request::get(url.clone()), &gate, &permit(&mut cx))
            .await
            .unwrap();
        let second = client
            .fetch(&Request::get(url), &gate, &permit(&mut cx))
            .await
            .unwrap();
        assert_eq!(second.body, b"yes");
        assert_eq!(client.jar.len(), 1);
    }

    #[tokio::test]
    async fn a_redirect_out_of_scope_is_refused_before_it_is_followed() {
        let addr = serve("HTTP/1.1 302 Found\r\nLocation: http://elsewhere.example/\r\nContent-Length: 0\r\n\r\n").await;
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let url = format!("http://127.0.0.1:{}/", addr.port());
        let err = client()
            .follow(&url, &gate, &permit(&mut cx), &|candidate: &Url| {
                candidate.host == "127.0.0.1"
            })
            .await
            .unwrap_err();
        assert!(err.contains("outside the scan's scope"), "{err}");
    }

    #[tokio::test]
    async fn a_cookie_with_a_control_byte_never_reaches_the_next_request() {
        // The server answers with a `Set-Cookie` whose value carries a bare LF. If the jar kept it,
        // the next request would go out with an injected header line.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let Ok((mut first, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            let _ = first.read(&mut buf).await;
            let _ = first
                .write_all(
                    b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc\nX-Injected: yes\r\n\
                      Content-Length: 2\r\n\r\nok",
                )
                .await;
            let Ok((mut second, _)) = listener.accept().await else {
                return;
            };
            let n = second.read(&mut buf).await.unwrap_or(0);
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
            let _ = second
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        });
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let url = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let mut client = client();
        client
            .fetch(&Request::get(url.clone()), &gate, &permit(&mut cx))
            .await
            .unwrap();
        client
            .fetch(&Request::get(url), &gate, &permit(&mut cx))
            .await
            .unwrap();
        let seen = rx.await.unwrap();
        assert!(!seen.contains("X-Injected"), "header injection: {seen:?}");
        assert!(!seen.contains("Cookie: sid=abc\n"), "{seen:?}");
        assert!(client.jar.is_empty(), "the hostile cookie was stored");
    }

    #[tokio::test]
    async fn a_user_agent_with_a_control_byte_is_refused() {
        let addr = serve("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let options = Options {
            user_agent: Some("probe\r\nX-Injected: yes".into()),
            ..Options::default()
        };
        let url = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let err = Client::new(options)
            .fetch(&Request::get(url), &gate, &permit(&mut cx))
            .await
            .unwrap_err();
        assert!(err.contains("User-Agent"), "{err}");
    }

    #[tokio::test]
    async fn a_post_carries_its_body_and_length() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let seen = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = if seen.contains("Content-Length: 7") && seen.ends_with("a=1&b=2") {
                "ok"
            } else {
                "no"
            };
            let _ = socket
                .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{body}").as_bytes())
                .await;
        });
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let url = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let response = client()
            .fetch(
                &Request::post(url, b"a=1&b=2".to_vec()),
                &gate,
                &permit(&mut cx),
            )
            .await
            .unwrap();
        assert_eq!(response.body, b"ok");
    }

    #[test]
    fn chunked_decoding_stops_at_a_malformed_chunk() {
        assert_eq!(
            decode_chunked(b"3\r\nabc\r\n0\r\n\r\n"),
            (b"abc".to_vec(), true)
        );
        // No terminating chunk: the data is there, but the body is short.
        assert_eq!(decode_chunked(b"3\r\nabc"), (b"abc".to_vec(), false));
        assert_eq!(decode_chunked(b"zz\r\nabc"), (Vec::new(), false));
        assert_eq!(decode_chunked(b"0\r\n\r\n"), (Vec::new(), true));
    }

    #[test]
    fn the_request_validator_refuses_what_it_cannot_write() {
        let url = Url::parse("http://h.example/").unwrap();
        assert!(validate_request(&Request::get(url.clone())).is_ok());
        let mut unknown = Request::get(url.clone());
        unknown.method = "TRACE".into();
        assert!(validate_request(&unknown).is_err(), "an unknown method");
        assert!(
            validate_request(&Request::get(url.clone()).header("Bad Name", "v")).is_err(),
            "a header name with a space"
        );
        assert!(
            validate_request(&Request::get(url.clone()).header("X", "a\r\nb")).is_err(),
            "a header value with CRLF"
        );
        assert!(validate_request(&Request::get(url).header("X-Ok", "fine")).is_ok());
    }

    /// A one-shot server that also counts the connections it accepted.
    async fn serve_counting(
        response: &'static str,
        accepted: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = socket.read(&mut [0u8; 4096]).await;
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn a_short_content_length_body_is_truncated() {
        let addr = serve("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n0123456789").await;
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let url = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let response = client()
            .fetch(&Request::get(url), &gate, &permit(&mut cx))
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"0123456789");
        assert!(
            response.truncated,
            "a body shorter than its Content-Length is not a complete body"
        );
    }

    #[tokio::test]
    async fn a_chunked_body_without_its_terminator_is_truncated() {
        let addr =
            serve("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n").await;
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let url = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let response = client()
            .fetch(&Request::get(url), &gate, &permit(&mut cx))
            .await
            .unwrap();
        assert_eq!(response.body, b"hello");
        assert!(
            response.truncated,
            "a chunked body without a 0-size chunk did not finish"
        );
    }

    #[tokio::test]
    async fn bytes_past_the_content_length_are_trimmed() {
        let addr = serve("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA").await;
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let url = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let response = client()
            .fetch(&Request::get(url), &gate, &permit(&mut cx))
            .await
            .unwrap();
        assert_eq!(response.body, b"hello");
        assert!(
            !response.truncated,
            "the body arrived in full; the extra bytes are not part of it"
        );
    }

    #[tokio::test]
    async fn a_redirect_is_returned_when_following_is_disabled() {
        let addr = serve(
            "HTTP/1.1 302 Found\r\nLocation: http://elsewhere.example/\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let url = format!("http://127.0.0.1:{}/", addr.port());
        let mut client = client();
        client.options.max_redirects = 0;
        let response = client
            .follow(&url, &gate, &permit(&mut cx), &|candidate: &Url| {
                candidate.host == "127.0.0.1"
            })
            .await
            .unwrap();
        assert_eq!(
            response.status, 302,
            "--no-follow returns the redirect itself"
        );
        assert_eq!(
            response.header("location"),
            Some("http://elsewhere.example/"),
            "the Location header is part of the answer"
        );
    }

    #[tokio::test]
    async fn a_request_with_a_control_byte_is_refused_before_a_connection_is_opened() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let url = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let hostile = Request::get(url.clone()).header("X-Test", "one\r\nInjected: yes");
        let err = client()
            .fetch(&hostile, &gate, &permit(&mut cx))
            .await
            .unwrap_err();
        assert!(err.contains("control byte"), "{err}");
        let mut smuggled_method = Request::get(url);
        smuggled_method.method = "GET\r\nX-Injected: yes".into();
        assert!(
            client()
                .fetch(&smuggled_method, &gate, &permit(&mut cx))
                .await
                .is_err()
        );
        // Nothing was written because nothing was even connected.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
            "a refused request must not open a connection"
        );
    }

    #[tokio::test]
    async fn a_location_with_a_control_byte_is_refused_and_nothing_is_followed() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let accepted = Arc::new(AtomicUsize::new(0));
        let addr = serve_counting(
            "HTTP/1.1 302 Found\r\nLocation: /next\nInjected: yes\r\nContent-Length: 0\r\n\r\n",
            accepted.clone(),
        )
        .await;
        let gate = gate();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let url = format!("http://127.0.0.1:{}/", addr.port());
        let err = client()
            .follow(&url, &gate, &permit(&mut cx), &|_: &Url| true)
            .await
            .unwrap_err();
        assert!(err.contains("control character"), "{err}");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "the redirect carrying the control byte was not followed"
        );
    }
}
