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
        let started = Instant::now();
        let url = request.url.clone();
        let secure = url.scheme == Scheme::Https;
        let mut conn = connect(&url, self.options.timeout, gate).await?;
        let tls = self.tls(&mut conn, &url).await?;
        let negotiated_h2 = tls.clone().flatten().as_deref() == Some("h2");
        let agent = self.options.user_agent.clone().unwrap_or_else(|| {
            "NetworkScope/0.6 (+https://github.com/Sparkz400/network-scope)".into()
        });
        let cookie = self.jar.header(&url.host, secure);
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
        head.push_str(&format!("User-Agent: {agent}\r\nAccept: */*\r\n"));
        if let Some(cookie) = self.jar.header(&url.host, secure) {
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
    let data = if chunked {
        read_to_end(conn, leftover, max_body.saturating_add(64 << 10), deadline).await
    } else if let Some(len) = content_length {
        read_until(conn, leftover, len, max_body, deadline).await
    } else {
        read_to_end(conn, leftover, max_body.saturating_add(1), deadline).await
    };
    let mut decoded = if chunked { decode_chunked(&data) } else { data };
    let mut truncated = false;
    if decoded.len() > max_body {
        decoded.truncate(max_body);
        truncated = true;
    }
    Ok((status, reason, headers, decoded, truncated))
}

/// Reads until `data` holds `want` bytes (or the cap, or EOF, or the deadline).
async fn read_until(
    conn: &mut Conn,
    mut data: Vec<u8>,
    want: usize,
    cap: usize,
    deadline: Instant,
) -> Vec<u8> {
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
    data
}

/// Reads until EOF (or the byte cap, or the deadline).
async fn read_to_end(conn: &mut Conn, mut data: Vec<u8>, cap: usize, deadline: Instant) -> Vec<u8> {
    let mut chunk = [0u8; 8192];
    while data.len() <= cap {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, conn.read(&mut chunk)).await {
            Err(_) | Ok(Err(_)) | Ok(Ok(0)) => break,
            Ok(Ok(n)) => data.extend_from_slice(&chunk[..n]),
        }
    }
    data
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Decodes a chunked body, stopping at the first malformed chunk.
fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(line_end) = find(data, b"\r\n") {
        let size_text = String::from_utf8_lossy(&data[..line_end]).to_string();
        let size_text = size_text.split(';').next().unwrap_or("").trim().to_string();
        let Ok(size) = usize::from_str_radix(&size_text, 16) else {
            break;
        };
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size {
            out.extend_from_slice(data);
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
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
        assert_eq!(decode_chunked(b"3\r\nabc\r\n0\r\n\r\n"), b"abc");
        assert_eq!(decode_chunked(b"3\r\nabc"), b"abc");
        assert_eq!(decode_chunked(b"zz\r\nabc"), b"");
    }
}
