// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The discovery pass and its safe oracles (PLAN.md W6).
//!
//! What this module does is narrow on purpose: it fetches the pages a crawl found, looks at what came
//! back, and reports **observations**. It does not claim a vulnerability, because most of what makes
//! a reflection dangerous is *where* in the document it lands — a token echoed into a `<div>` is not
//! an XSS, and a token echoed into `<script>` is not necessarily one either. So every finding says
//! what was seen and what it does not prove.
//!
//! The oracles:
//!
//! - **Reflection** — send a unique token in a GET parameter and see whether it comes back, and
//!   whether the server escaped the HTML metacharacters in it. Escaped is not "safe"; it is "escaped
//!   in this position for this value".
//! - **Open redirect** — send a `//network-scope.invalid/` value and look at `Location:`. Only the
//!   response headers are read: the redirect is **never followed**, because the point is where it
//!   points, not where it goes. `.invalid` is reserved by RFC 2606 and resolves to nothing.
//! - **Missing security headers** — reported as "not present in this response", which is all a
//!   response can show. A proxy may add them.
//! - **Directory listing** — the `Index of /` shape.
//! - **Allowed methods** — `OPTIONS` is an observation; nothing is sent that changes state.
//!
//! Everything here is `Observe`-class: GET, HEAD-like reads and `OPTIONS`. No POST is sent, no form is
//! submitted, and the probe count is bounded so a discovery pass is not a load test.
use super::{
    client::{Client, Request, Response},
    spider::{self, Config as SpiderConfig},
    url::Url,
};
use crate::authority::{Observe, Permit};
use crate::core::Gate;
use std::time::Duration;

/// The token put into a parameter to see whether it comes back.
pub const PROBE_TOKEN: &str = "nsprobe7f3a19c4";
/// The reserved domain an open-redirect probe points at (RFC 2606: `.invalid` never resolves).
pub const REDIRECT_TARGET: &str = "//network-scope.invalid/probe";

/// How a discovery pass is bounded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub max_pages: usize,
    pub max_depth: usize,
    pub delay: Duration,
    /// Run the probes (reflection, redirect, OPTIONS) as well as the header checks.
    pub probes: bool,
    /// The most requests the probes may spend in total.
    pub max_probes: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_pages: 100,
            max_depth: 2,
            delay: Duration::from_millis(50),
            probes: true,
            max_probes: 60,
        }
    }
}

/// One observation.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Finding {
    pub url: String,
    pub kind: String,
    pub detail: String,
    /// What the observation does prove.
    pub proves: String,
    /// What it does **not** prove — the sentence that keeps a report honest.
    pub does_not_prove: String,
}

/// The result of a discovery pass.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Discovery {
    pub start: String,
    pub pages: usize,
    pub findings: Vec<Finding>,
    /// How many probe requests were spent.
    pub probes: usize,
    pub notes: Vec<String>,
}

impl Discovery {
    /// The text report.
    pub fn text(&self) -> String {
        let mut out = format!(
            "Discovery of {}: {} page(s), {} observation(s), {} probe request(s)\n\n",
            self.start,
            self.pages,
            self.findings.len(),
            self.probes
        );
        if self.findings.is_empty() {
            out.push_str(
                "Nothing was observed. This is not proof that the application is well configured: \
                 only the pages listed above were read.\n",
            );
        }
        for finding in &self.findings {
            out.push_str(&format!(
                "  [{}] {}\n    {}\n    proves: {}\n    does not prove: {}\n",
                shown(&finding.kind, 32),
                shown(&finding.url, 400),
                shown(&finding.detail, 400),
                shown(&finding.proves, 400),
                shown(&finding.does_not_prove, 400)
            ));
        }
        for note in &self.notes {
            out.push_str(&format!("\nnote: {}\n", shown(note, 400)));
        }
        out
    }
}

/// One value for the text report: capped, then escaped. The findings quote what a server sent back
/// (a `Location`, an `Allow`, a reflected value), so they are device text; JSON keeps the raw value.
fn shown(raw: &str, max: usize) -> String {
    let mut out: String = raw.chars().take(max).collect();
    if raw.chars().count() > max {
        out.push('…');
    }
    crate::text::escape(&out)
}

/// The security headers a browser relies on, with what each absence means.
pub const SECURITY_HEADERS: [(&str, &str); 5] = [
    (
        "content-security-policy",
        "a script injected into this page would run (no CSP restriction observed)",
    ),
    (
        "x-content-type-options",
        "a browser may sniff a response as a different type than declared",
    ),
    (
        "x-frame-options",
        "the page may be framed by another site (no framing restriction observed)",
    ),
    (
        "referrer-policy",
        "the full URL may leak to other origins in the Referer header",
    ),
    (
        "strict-transport-security",
        "a browser may keep using plain HTTP for this host",
    ),
];

/// Headers that are not in this response, with the sentence for each.
pub fn missing_headers(response: &Response) -> Vec<(&'static str, &'static str)> {
    SECURITY_HEADERS
        .iter()
        .filter(|(name, _)| response.header(name).is_none())
        .copied()
        .collect()
}

/// The headers worth reporting as absent for *this* response.
///
/// `Strict-Transport-Security` is a TLS instruction: a browser ignores it on a plain-HTTP response,
/// so its absence there is not an observation at all. Over TLS it is the header that decides whether
/// the *next* visit can be downgraded, so its absence is exactly what this pass should report.
pub fn reported_missing_headers(response: &Response) -> Vec<(&'static str, &'static str)> {
    let mut missing = missing_headers(response);
    if !response.tls {
        missing.retain(|(name, _)| *name != "strict-transport-security");
    }
    missing
}

/// How a token came back in a body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reflection {
    /// The token is not in the body.
    Absent,
    /// The token is there with its HTML metacharacters escaped.
    Escaped,
    /// The token is there verbatim, including the `<` and `>` of the probe.
    Unescaped,
}

impl Reflection {
    pub const fn id(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Escaped => "escaped",
            Self::Unescaped => "unescaped",
        }
    }
}

/// The probe value: a token with the metacharacters an XSS needs, so escaping is visible.
///
/// `nsprobe7f3a19c4` is the marker; `<>"` are the things that must be escaped to be inert in HTML.
pub fn probe_value() -> String {
    format!("{PROBE_TOKEN}<>\"'")
}

/// Classifies what a body did with the probe value.
pub fn reflection(html: &str, token: &str) -> Reflection {
    // The raw form: the token followed by the metacharacters exactly as sent.
    let raw = format!("{token}<>\"'");
    if html.contains(&raw) {
        return Reflection::Unescaped;
    }
    // Escaped forms: `&lt;`, `&gt;`, `&quot;`, `&#39;`, `&#x27;`.
    let escaped = [
        format!("{token}&lt;&gt;"),
        format!("{token}&lt;"),
        format!("{token}&#60;"),
        format!("{token}&#x3c;"),
    ];
    if escaped.iter().any(|form| html.contains(form.as_str())) {
        return Reflection::Escaped;
    }
    if html.contains(token) {
        // The token came back but the metacharacters did not: reflected into a context that stripped
        // them. Still worth naming, and definitely not "safe".
        return Reflection::Escaped;
    }
    Reflection::Absent
}

/// True when the body looks like a directory index.
pub fn looks_like_directory_listing(title: Option<&str>, body: &str) -> bool {
    if let Some(title) = title
        && title.trim().to_ascii_lowercase().starts_with("index of ")
    {
        return true;
    }
    let head: String = body.chars().take(2000).collect();
    head.contains("Directory listing for") || head.contains("Index of /")
}

/// The methods an `Allow` header names, upper-cased and de-duplicated.
pub fn allowed_methods(allow: &str) -> Vec<String> {
    let mut methods: Vec<String> = allow
        .split(',')
        .map(|m| m.trim().to_ascii_uppercase())
        .filter(|m| !m.is_empty() && m.chars().all(|c| c.is_ascii_alphabetic()))
        .collect();
    methods.sort();
    methods.dedup();
    methods
}

/// Runs the discovery pass: crawl, then check each page.
pub async fn run(
    start: &Url,
    config: &Config,
    client: &mut Client,
    gate: &Gate,
    permit: &Permit<'_, Observe>,
) -> Discovery {
    let crawl = spider::crawl(
        start,
        &SpiderConfig {
            max_pages: config.max_pages,
            max_depth: config.max_depth,
            max_bytes: 16 << 20,
            delay: config.delay,
            respect_robots: true,
        },
        client,
        gate,
        permit,
    )
    .await;
    let mut discovery = Discovery {
        start: start.to_string(),
        pages: crawl.pages.len(),
        findings: vec![],
        probes: 0,
        notes: vec![
            "Pages are fetched twice: once by the crawl and once for the header and probe checks, \
             because the crawl keeps a summary and not the response."
                .into(),
        ],
    };
    if !crawl.errors.is_empty() {
        discovery.notes.push(format!(
            "{} page(s) could not be fetched; see the crawl errors.",
            crawl.errors.len()
        ));
    }
    // The readable pages, in discovery order.
    let targets: Vec<Url> = crawl
        .pages
        .iter()
        .filter(|page| (200..300).contains(&page.status))
        .map(|page| page.url.clone())
        .take(config.max_pages.min(50))
        .collect();
    let params = collect_params(&crawl);
    let mut budget = config.max_probes;
    for url in &targets {
        let response = match client.fetch(&Request::get(url.clone()), gate, permit).await {
            Ok(response) => response,
            Err(e) => {
                discovery
                    .notes
                    .push(format!("{url} could not be re-read for the checks: {e}"));
                continue;
            }
        };
        let is_html = response
            .header("content-type")
            .map(|t| t.to_ascii_lowercase().contains("html"))
            .unwrap_or(false)
            || response.body.starts_with(b"<!DOCTYPE html");
        // HSTS is meaningful only on a TLS response; `reported_missing_headers` draws that line.
        header_findings(&mut discovery, url, &reported_missing_headers(&response));
        if is_html {
            let body = String::from_utf8_lossy(&response.body).to_string();
            let title = title_of(&body);
            if looks_like_directory_listing(title.as_deref(), &body) {
                discovery.findings.push(Finding {
                    url: url.to_string(),
                    kind: "directory-listing".into(),
                    detail: "the response looks like a directory index".into(),
                    proves: "the server answered with a listing-shaped body".into(),
                    does_not_prove: "that the listing exposes anything sensitive — read it before \
                                     reporting it"
                        .into(),
                });
            }
            // OPTIONS: an observation of what the server says it allows.
            if config.probes && budget > 0 {
                budget -= 1;
                discovery.probes += 1;
                let mut options = Request::get(url.clone());
                options.method = "OPTIONS".into();
                if let Ok(answer) = client.fetch(&options, gate, permit).await
                    && let Some(allow) = answer.header("allow")
                {
                    let methods = allowed_methods(allow);
                    let risky: Vec<&String> = methods
                        .iter()
                        .filter(|m| !matches!(m.as_str(), "GET" | "HEAD" | "OPTIONS" | "POST"))
                        .collect();
                    if !risky.is_empty() {
                        discovery.findings.push(Finding {
                            url: url.to_string(),
                            kind: "methods".into(),
                            detail: format!("OPTIONS allows {}", methods.join(", ")),
                            proves: "the server answered OPTIONS with these methods".into(),
                            does_not_prove: "that the methods are reachable by an unauthenticated \
                                             caller, or that any of them is dangerous"
                                .into(),
                        });
                    }
                }
            }
        }
        // The probes run against the start URL once, not against every page: a reflection is a
        // property of the parameter, not of the page count.
        if config.probes && budget > 0 && *url == *start {
            for param in params.iter().take(10) {
                if budget == 0 {
                    break;
                }
                budget -= 1;
                discovery.probes += 1;
                probe_reflection(&mut discovery, client, url, param, gate, permit).await;
                if budget == 0 {
                    break;
                }
                budget -= 1;
                discovery.probes += 1;
                probe_redirect(&mut discovery, client, url, param, gate, permit).await;
            }
        }
    }
    if config.probes && budget == 0 {
        discovery.notes.push(format!(
            "the probe budget ({}) was reached",
            config.max_probes
        ));
    }
    discovery
}

fn header_findings(discovery: &mut Discovery, url: &Url, missing: &[(&'static str, &'static str)]) {
    for (name, meaning) in missing {
        discovery.findings.push(Finding {
            url: url.to_string(),
            kind: "header".into(),
            detail: format!("no `{name}` in the response — {meaning}"),
            proves: "that header was absent from this response".to_string(),
            does_not_prove: "that the application is unprotected: a proxy may add it, and another \
                             response may carry it"
                .into(),
        });
    }
}

async fn probe_reflection(
    discovery: &mut Discovery,
    client: &mut Client,
    url: &Url,
    param: &str,
    gate: &Gate,
    permit: &Permit<'_, Observe>,
) {
    let Some(probe_url) = with_param(url, param, &probe_value()) else {
        return;
    };
    let Ok(response) = client
        .fetch(&Request::get(probe_url.clone()), gate, permit)
        .await
    else {
        return;
    };
    let body = String::from_utf8_lossy(&response.body).to_string();
    let reflection = reflection(&body, PROBE_TOKEN);
    if reflection == Reflection::Absent {
        return;
    }
    discovery.findings.push(Finding {
        url: probe_url.to_string(),
        kind: "reflection".into(),
        detail: format!(
            "the `{param}` parameter came back {}",
            match reflection {
                Reflection::Unescaped => "verbatim, with `<`, `>`, `\"` and `'` intact",
                Reflection::Escaped => "with its HTML metacharacters escaped",
                Reflection::Absent => unreachable!(),
            }
        ),
        proves: "that the value is copied into the response".into(),
        does_not_prove: match reflection {
            Reflection::Unescaped => {
                "that it lands in an executable context: where the value is placed decides whether \
                 escaped output is even relevant, and a reflection is not an XSS"
            }
            _ => {
                "that the escaping is correct for the context it landed in, or that another \
                 position in the same page is not executable"
            }
        }
        .into(),
    });
}

async fn probe_redirect(
    discovery: &mut Discovery,
    client: &mut Client,
    url: &Url,
    param: &str,
    gate: &Gate,
    permit: &Permit<'_, Observe>,
) {
    let Some(probe_url) = with_param(url, param, REDIRECT_TARGET) else {
        return;
    };
    let Ok(response) = client
        .fetch(&Request::get(probe_url.clone()), gate, permit)
        .await
    else {
        return;
    };
    // Only the header is read: the redirect is not followed.
    let Some(location) = response.header("location") else {
        return;
    };
    let points_away = location.starts_with("//")
        || location
            .to_ascii_lowercase()
            .contains("network-scope.invalid")
        || location.starts_with("http://")
        || location.starts_with("https://");
    if !points_away {
        return;
    }
    discovery.findings.push(Finding {
        url: probe_url.to_string(),
        kind: "open-redirect".into(),
        detail: format!(
            "`{param}` was copied into `Location: {location}` without being constrained"
        ),
        proves: "that the parameter reaches a redirect target".into(),
        does_not_prove: "that a victim's browser would follow it: same-origin policy, referrer \
                         checks and the client's own redirect rules all sit between the header and \
                         the navigation. The redirect was not followed"
            .into(),
    });
}

/// Adds or replaces one query parameter.
pub fn with_param(url: &Url, param: &str, value: &str) -> Option<Url> {
    if param.is_empty() {
        return None;
    }
    let mut pairs: Vec<String> = vec![];
    for pair in url.query.split('&').filter(|p| !p.is_empty()) {
        let name = pair.split('=').next().unwrap_or("");
        if name != param {
            pairs.push(pair.to_string());
        }
    }
    pairs.push(format!("{}={}", encode(param), encode(value)));
    let mut next = url.clone();
    next.query = pairs.join("&");
    Some(next)
}

fn encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn title_of(html: &str) -> Option<String> {
    spider::extract_title(html)
}

/// The parameter names the crawl saw: GET form fields and the query strings of the links.
pub fn collect_params(crawl: &spider::Crawl) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for form in &crawl.forms {
        if form.method == "GET" {
            for field in &form.fields {
                if !out.contains(&field.name) {
                    out.push(field.name.clone());
                }
            }
        }
    }
    for link in &crawl.links {
        for pair in link.query.split('&').filter(|p| !p.is_empty()) {
            let name = pair.split('=').next().unwrap_or("").to_string();
            if !name.is_empty() && !out.contains(&name) {
                out.push(name);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(headers: &[(&str, &str)], body: &str) -> Response {
        Response {
            status: 200,
            reason: "OK".into(),
            headers: headers
                .iter()
                .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
            truncated: false,
            elapsed_ms: 1,
            tls: false,
            alpn: None,
            url: Url::parse("http://app.example/").unwrap(),
        }
    }

    #[test]
    fn missing_headers_names_each_absence() {
        let bare = response(&[], "<html></html>");
        let missing = missing_headers(&bare);
        assert_eq!(missing.len(), SECURITY_HEADERS.len());
        assert!(missing.iter().any(|(n, _)| *n == "content-security-policy"));
        let hardened = response(
            &[
                ("Content-Security-Policy", "default-src 'self'"),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Strict-Transport-Security", "max-age=31536000"),
            ],
            "<html></html>",
        );
        assert!(missing_headers(&hardened).is_empty());
    }

    #[test]
    fn hsts_is_reported_only_when_the_response_came_over_tls() {
        // Over TLS, a missing HSTS header is an observation: nothing tells the browser to stay on
        // HTTPS for the next visit.
        let mut tls = response(&[], "<html></html>");
        tls.tls = true;
        let names: Vec<&str> = reported_missing_headers(&tls)
            .iter()
            .map(|(name, _)| *name)
            .collect();
        assert!(names.contains(&"strict-transport-security"), "{names:?}");
        // Over plain HTTP it cannot be set, so it is never reported.
        let plain = response(&[], "<html></html>");
        assert!(!plain.tls);
        let names: Vec<&str> = reported_missing_headers(&plain)
            .iter()
            .map(|(name, _)| *name)
            .collect();
        assert!(
            !names.contains(&"strict-transport-security"),
            "HSTS must not be reported for a plain-HTTP response: {names:?}"
        );
        // The other headers are still reported on both.
        assert!(names.contains(&"content-security-policy"), "{names:?}");
    }

    #[test]
    fn the_text_report_escapes_what_the_server_wrote() {
        let discovery = Discovery {
            start: "http://app.example/".into(),
            pages: 1,
            findings: vec![Finding {
                url: "http://app.example/?q=x".into(),
                kind: "open-redirect".into(),
                detail: "`q` reached `Location: //evil.example/\u{1b}[31m\nX-Fake: yes`".into(),
                proves: "p".into(),
                does_not_prove: "d".into(),
            }],
            probes: 1,
            notes: vec!["a note with \u{1b}[2J and a line\nInjected: yes".into()],
        };
        let text = discovery.text();
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(
            !text
                .lines()
                .any(|line| line.trim_start().starts_with("X-Fake")),
            "a server value forged a report line: {text:?}"
        );
        assert!(
            !text
                .lines()
                .any(|line| line.trim_start().starts_with("Injected")),
            "a note forged a report line: {text:?}"
        );
    }

    #[test]
    fn a_reflection_is_classified_by_whether_the_metacharacters_survived() {
        let probe = probe_value();
        assert_eq!(
            reflection("<div>nothing</div>", PROBE_TOKEN),
            Reflection::Absent
        );
        assert_eq!(
            reflection(&format!("<div>{probe}</div>"), PROBE_TOKEN),
            Reflection::Unescaped
        );
        assert_eq!(
            reflection(
                &format!("<div>{PROBE_TOKEN}&lt;&gt;&quot;&#39;</div>"),
                PROBE_TOKEN
            ),
            Reflection::Escaped
        );
        // The token alone, metacharacters stripped.
        assert_eq!(
            reflection(&format!("<div>{PROBE_TOKEN}</div>"), PROBE_TOKEN),
            Reflection::Escaped
        );
    }

    #[test]
    fn a_directory_listing_is_recognised_by_its_shape() {
        assert!(looks_like_directory_listing(Some("Index of /backup"), ""));
        assert!(looks_like_directory_listing(
            None,
            "<h1>Index of /files</h1>"
        ));
        assert!(looks_like_directory_listing(
            None,
            "<title>Directory listing for /</title>"
        ));
        assert!(!looks_like_directory_listing(
            Some("Home"),
            "<h1>Welcome</h1>"
        ));
    }

    #[test]
    fn the_allow_header_is_parsed_and_deduplicated() {
        assert_eq!(
            allowed_methods("GET, POST,OPTIONS"),
            vec!["GET".to_string(), "OPTIONS".to_string(), "POST".to_string()]
        );
        assert_eq!(allowed_methods(""), Vec::<String>::new());
        // Nonsense entries are dropped rather than reported as methods.
        assert_eq!(allowed_methods("GET, <script>"), vec!["GET".to_string()]);
    }

    #[test]
    fn a_parameter_is_added_or_replaced_in_the_query() {
        let url = Url::parse("http://app.example/search?q=1&page=2").unwrap();
        let next = with_param(&url, "q", "x y").unwrap();
        assert_eq!(next.query, "page=2&q=x%20y");
        let next = with_param(&url, "new", "v").unwrap();
        assert_eq!(next.query, "q=1&page=2&new=v");
        assert!(with_param(&url, "", "v").is_none());
    }

    #[tokio::test]
    async fn a_mock_site_yields_headers_a_reflection_and_the_allowed_methods() {
        use crate::authority::{Cx, Lease};
        // A site with no security headers, a GET form whose value is echoed unescaped, and an
        // OPTIONS answer that names PUT.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buffer = [0u8; 4096];
                    let n = socket.read(&mut buffer).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..n]).to_string();
                    let mut parts = request.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let target = parts.next().unwrap_or("/").to_string();
                    let response = if target.starts_with("/robots.txt") {
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n"
                            .to_string()
                    } else if method == "OPTIONS" {
                        "HTTP/1.1 204 No Content\r\nAllow: GET, HEAD, POST, PUT, OPTIONS\r\nContent-Length: 0\r\n\r\n"
                            .to_string()
                    } else {
                        // Echo the `q` parameter verbatim.
                        let value = target
                            .split_once("q=")
                            .map(|(_, rest)| rest.split('&').next().unwrap_or("").to_string())
                            .unwrap_or_default();
                        let decoded = value
                            .replace("%3C", "<")
                            .replace("%3E", ">")
                            .replace("%22", "\"")
                            .replace("%27", "'")
                            .replace("%20", " ");
                        let body = format!(
                            "<html><title>Home</title><form method=\"get\" action=\"/\"><input name=\"q\"></form><div>{decoded}</div></html>"
                        );
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        let start = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let gate = Gate::unlimited();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let permit = cx
            .authorize::<Observe>(crate::policy::Technique::Http)
            .unwrap();
        let mut client = Client::new(super::super::client::Options::default());
        let config = Config {
            delay: Duration::ZERO,
            ..Config::default()
        };
        let discovery = run(&start, &config, &mut client, &gate, &permit).await;
        let kinds: Vec<&str> = discovery.findings.iter().map(|f| f.kind.as_str()).collect();
        assert!(kinds.contains(&"reflection"), "{:?}", discovery.findings);
        assert!(kinds.contains(&"methods"), "{:?}", discovery.findings);
        let reflection = discovery
            .findings
            .iter()
            .find(|f| f.kind == "reflection")
            .unwrap();
        assert!(reflection.detail.contains("verbatim"), "{reflection:?}");
        assert!(
            reflection.does_not_prove.contains("not an XSS"),
            "{reflection:?}"
        );
        let methods = discovery
            .findings
            .iter()
            .find(|f| f.kind == "methods")
            .unwrap();
        assert!(methods.detail.contains("PUT"), "{methods:?}");
        // Every observation carries the two sentences.
        for finding in &discovery.findings {
            assert!(!finding.proves.is_empty());
            assert!(!finding.does_not_prove.is_empty());
        }
        assert!(discovery.probes > 0);
    }

    #[test]
    fn parameters_are_collected_from_get_forms_and_links() {
        let crawl = spider::Crawl {
            start: Url::parse("http://app.example/").unwrap(),
            pages: vec![],
            links: vec![Url::parse("http://app.example/p?alpha=1&beta=2").unwrap()],
            forms: vec![spider::Form {
                action: Url::parse("http://app.example/login").unwrap(),
                method: "GET".into(),
                fields: vec![
                    spider::Field {
                        name: "user".into(),
                        kind: "text".into(),
                    },
                    spider::Field {
                        name: "alpha".into(),
                        kind: "text".into(),
                    },
                ],
            }],
            errors: vec![],
            disallowed: vec![],
            stopped: None,
        };
        assert_eq!(collect_params(&crawl), vec!["user", "alpha", "beta"]);
    }
}
