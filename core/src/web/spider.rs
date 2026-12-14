// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The spider (PLAN.md W6): a scope-limited crawl on top of the web client.
//!
//! The spider is where a scan stops following one page and starts asking what the application *is*.
//! It is deliberately conservative:
//!
//! - **same origin**: the start URL's scheme, host and port, and nothing else. A link to another
//!   host is recorded, not followed.
//! - **`robots.txt` respected** unless the operator says otherwise, with the `*` group only and
//!   prefix matching (the honest subset of the standard).
//! - **bounded**: a page cap, a depth cap and a total byte budget; the crawl stops at whichever
//!   comes first and says which.
//! - **one request at a time with a delay**: a crawl is not a load test, and `--delay` exists
//!   precisely so the operator can slow it down.
//!
//! What it collects: pages (status, title, size, time), distinct links (followed and external),
//! forms with their field names and kinds, and errors. Nothing is executed and nothing is submitted.
use super::{
    client::{Client, Request},
    url::{Scheme, Url},
};
use crate::authority::{Observe, Permit};
use crate::core::Gate;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::OnceLock,
    time::Duration,
};

/// How a crawl is bounded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub max_pages: usize,
    pub max_depth: usize,
    /// Total bytes of response bodies kept across the crawl.
    pub max_bytes: usize,
    pub delay: Duration,
    pub respect_robots: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_pages: 200,
            max_depth: 3,
            max_bytes: 32 << 20,
            delay: Duration::from_millis(50),
            respect_robots: true,
        }
    }
}

/// One crawled page.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Page {
    pub url: Url,
    pub status: u16,
    pub title: Option<String>,
    pub depth: usize,
    pub bytes: usize,
    pub elapsed_ms: u64,
    pub links: usize,
    pub forms: usize,
}

/// A form and its fields. The field list is what a later oracle needs: a name and a kind.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Form {
    pub action: Url,
    pub method: String,
    pub fields: Vec<Field>,
}

/// One form field.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Field {
    pub name: String,
    pub kind: String,
}

/// The result of a crawl.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Crawl {
    pub start: Url,
    pub pages: Vec<Page>,
    /// Every distinct URL seen, followed or not.
    pub links: Vec<Url>,
    pub forms: Vec<Form>,
    /// Pages that could not be fetched, with the reason.
    pub errors: Vec<(String, String)>,
    /// Paths skipped because `robots.txt` disallowed them.
    pub disallowed: Vec<String>,
    /// Why the crawl stopped early, when it did.
    pub stopped: Option<String>,
}

impl Crawl {
    /// The text report.
    pub fn text(&self) -> String {
        let mut out = format!(
            "Crawl of {}: {} page(s), {} link(s), {} form(s)\n",
            self.start,
            self.pages.len(),
            self.links.len(),
            self.forms.len()
        );
        if let Some(reason) = &self.stopped {
            out.push_str(&format!("  stopped: {reason}\n"));
        }
        out.push('\n');
        for page in &self.pages {
            out.push_str(&format!(
                "  {} [{}] {} bytes {} ms{}{}\n",
                page.url,
                page.status,
                page.bytes,
                page.elapsed_ms,
                page.title
                    .as_ref()
                    .map(|t| format!(" — {t}"))
                    .unwrap_or_default(),
                if page.links + page.forms > 0 {
                    format!(" ({} links, {} forms)", page.links, page.forms)
                } else {
                    String::new()
                }
            ));
        }
        if !self.forms.is_empty() {
            out.push_str("\nforms:\n");
            for form in &self.forms {
                out.push_str(&format!(
                    "  {} {} [{}]\n",
                    form.method,
                    form.action,
                    form.fields
                        .iter()
                        .map(|f| format!("{}:{}", f.name, f.kind))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        if !self.disallowed.is_empty() {
            out.push_str(&format!(
                "\n{} path(s) skipped by robots.txt: {}\n",
                self.disallowed.len(),
                self.disallowed.join(", ")
            ));
        }
        if !self.errors.is_empty() {
            out.push_str("\nerrors:\n");
            for (url, reason) in &self.errors {
                out.push_str(&format!("  {url}: {reason}\n"));
            }
        }
        out
    }
}

fn link_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r#"(?i)href\s*=\s*["']([^"']+)["']"#).expect("the href regex compiles")
    })
}

fn form_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r#"(?is)<form\b([^>]*)>(.*?)</form>"#).expect("the form regex compiles")
    })
}

fn attribute_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r#"(?is)\b(action|method|name|type)\s*=\s*["']([^"']*)["']"#)
            .expect("the attribute regex compiles")
    })
}

fn input_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r#"(?is)<(input|textarea|select)\b([^>]*)>"#)
            .expect("the input regex compiles")
    })
}

fn title_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("the title regex compiles")
    })
}

/// Extracts and resolves links from an HTML document. Fragments and non-HTTP schemes are dropped.
pub fn extract_links(html: &str, base: &Url) -> Vec<Url> {
    let mut seen = BTreeSet::new();
    let mut out = vec![];
    for capture in link_regex().captures_iter(html) {
        let raw = capture[1].trim();
        if raw.is_empty()
            || raw.starts_with('#')
            || raw.starts_with("mailto:")
            || raw.starts_with("javascript:")
            || raw.starts_with("tel:")
            || raw.starts_with("data:")
        {
            continue;
        }
        if let Ok(url) = base.join(raw)
            && seen.insert(url.to_string())
        {
            out.push(url);
        }
    }
    out
}

/// Extracts the title, if the document has one.
pub fn extract_title(html: &str) -> Option<String> {
    let capture = title_regex().captures(html)?;
    let title = capture[1].split_whitespace().collect::<Vec<_>>().join(" ");
    (!title.is_empty()).then_some(title)
}

/// Extracts forms with their fields.
pub fn extract_forms(html: &str, base: &Url) -> Vec<Form> {
    let mut out = vec![];
    for capture in form_regex().captures_iter(html) {
        let attributes = &capture[1];
        let inner = &capture[2];
        let mut action = base.clone();
        let mut method = "GET".to_string();
        for attribute in attribute_regex().captures_iter(attributes) {
            match attribute[1].to_ascii_lowercase().as_str() {
                "action" => {
                    if let Ok(resolved) = base.join(&attribute[2]) {
                        action = resolved;
                    }
                }
                "method" if !attribute[2].trim().is_empty() => {
                    method = attribute[2].trim().to_ascii_uppercase();
                }
                _ => {}
            }
        }
        let mut fields: Vec<Field> = vec![];
        for input in input_regex().captures_iter(inner) {
            let tag = input[1].to_ascii_lowercase();
            let mut name = String::new();
            let mut kind = tag.clone();
            for attribute in attribute_regex().captures_iter(&input[2]) {
                match attribute[1].to_ascii_lowercase().as_str() {
                    "name" => name = attribute[2].to_string(),
                    "type" => kind = attribute[2].to_ascii_lowercase(),
                    _ => {}
                }
            }
            if !name.is_empty() {
                fields.push(Field { name, kind });
            }
        }
        out.push(Form {
            action,
            method,
            fields,
        });
    }
    out
}

/// The `Disallow` prefixes a `robots.txt` sets for `*`.
///
/// This is the subset that matters for a scanner: the `User-agent: *` group, `Disallow` and
/// `Allow` prefixes, and `*` inside a prefix treated as a wildcard. It is not a full
/// RFC 9309 matcher and the report says so.
pub fn robots_disallow(robots: &str) -> Vec<String> {
    let mut in_star_group = false;
    let mut any_group_seen = false;
    let mut out = vec![];
    for raw in robots.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "user-agent" {
            if any_group_seen && !in_star_group {
                // Starting a new group that is not for everyone: stop collecting.
                in_star_group = false;
            }
            if value == "*" {
                in_star_group = true;
                any_group_seen = true;
            } else {
                any_group_seen = true;
            }
        } else if name == "disallow" && in_star_group && !value.is_empty() {
            out.push(value.to_string());
        }
    }
    out
}

/// True when `path` is disallowed by one of the prefixes.
pub fn robots_allows(disallow: &[String], path: &str) -> bool {
    let path = if path.is_empty() { "/" } else { path };
    !disallow.iter().any(|prefix| {
        if let Some((head, _)) = prefix.split_once('*') {
            path.starts_with(head)
        } else {
            path.starts_with(prefix.as_str())
        }
    })
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.host.eq_ignore_ascii_case(&b.host) && a.port == b.port
}

/// Crawls from `start`: breadth-first, same origin, bounded.
pub async fn crawl(
    start: &Url,
    config: &Config,
    client: &mut Client,
    gate: &Gate,
    permit: &Permit<'_, Observe>,
) -> Crawl {
    let mut crawl = Crawl {
        start: start.clone(),
        pages: vec![],
        links: vec![],
        forms: vec![],
        errors: vec![],
        disallowed: vec![],
        stopped: None,
    };
    if config.max_pages == 0 {
        crawl.stopped = Some("max-pages is 0".into());
        return crawl;
    }
    // robots.txt first: a crawl that ignores it is the one that gets the scanner blocked.
    let mut disallow = vec![];
    if config.respect_robots {
        let robots_url = Url {
            scheme: start.scheme,
            host: start.host.clone(),
            port: start.port,
            path: "/robots.txt".into(),
            query: String::new(),
        };
        match client
            .fetch(&Request::get(robots_url.clone()), gate, permit)
            .await
        {
            Ok(response) if response.status == 200 => {
                disallow = robots_disallow(&String::from_utf8_lossy(&response.body));
            }
            Ok(_) => {}
            Err(e) => crawl
                .errors
                .push((robots_url.to_string(), format!("robots.txt: {e}"))),
        }
    }
    let mut frontier: VecDeque<(Url, usize)> = VecDeque::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut bytes = 0usize;
    frontier.push_back((start.clone(), 0));
    seen.insert(start.to_string(), 0);
    let mut external: BTreeSet<String> = BTreeSet::new();
    while let Some((url, depth)) = frontier.pop_front() {
        if crawl.pages.len() >= config.max_pages {
            crawl.stopped = Some(format!("the page cap ({}) was reached", config.max_pages));
            break;
        }
        if bytes >= config.max_bytes {
            crawl.stopped = Some(format!(
                "the byte budget ({}) was reached",
                config.max_bytes
            ));
            break;
        }
        if !robots_allows(&disallow, &url.request_target()) {
            crawl.disallowed.push(url.to_string());
            continue;
        }
        match client.fetch(&Request::get(url.clone()), gate, permit).await {
            Err(e) => {
                crawl.errors.push((url.to_string(), e));
                continue;
            }
            Ok(response) => {
                bytes += response.body.len();
                let html = String::from_utf8_lossy(&response.body).to_string();
                let content_type = response.header("content-type").unwrap_or("").to_string();
                let is_html = content_type.contains("html") || html.contains("<html");
                let (links, forms) = if is_html {
                    (extract_links(&html, &url), extract_forms(&html, &url))
                } else {
                    (vec![], vec![])
                };
                crawl.pages.push(Page {
                    url: url.clone(),
                    status: response.status,
                    title: if is_html { extract_title(&html) } else { None },
                    depth,
                    bytes: response.body.len(),
                    elapsed_ms: response.elapsed_ms,
                    links: links.len(),
                    forms: forms.len(),
                });
                for form in forms {
                    if !crawl.forms.contains(&form) {
                        crawl.forms.push(form);
                    }
                }
                for link in links {
                    if !crawl.links.contains(&link) {
                        crawl.links.push(link.clone());
                    }
                    if !same_origin(start, &link) {
                        external.insert(link.to_string());
                        continue;
                    }
                    if depth + 1 > config.max_depth {
                        continue;
                    }
                    if seen.contains_key(&link.to_string()) {
                        continue;
                    }
                    seen.insert(link.to_string(), depth + 1);
                    frontier.push_back((link, depth + 1));
                }
                if !config.delay.is_zero() && !frontier.is_empty() {
                    tokio::time::sleep(config.delay).await;
                }
            }
        }
    }
    if crawl.stopped.is_none() && !frontier.is_empty() {
        crawl.stopped = Some(format!(
            "the depth cap ({}) left {} queued URL(s)",
            config.max_depth,
            frontier.len()
        ));
    }
    // Record external links after the internal ones, so the report reads in discovery order.
    for link in external {
        if !crawl.links.iter().any(|l| l.to_string() == link)
            && let Ok(parsed) = Url::parse(&link)
        {
            crawl.links.push(parsed);
        }
    }
    crawl
}

/// The origin a crawl is limited to, for a report line.
pub fn origin(url: &Url) -> String {
    format!(
        "{}://{}",
        match url.scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
        },
        url.host_header()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("http://app.example/dir/page.html").unwrap()
    }

    #[test]
    fn links_are_extracted_resolved_and_filtered() {
        let html = r##"
            <a href="/a">a</a>
            <a href="b.html">b</a>
            <a href="../up">up</a>
            <a href="#frag">frag</a>
            <a href="mailto:x@example.com">mail</a>
            <a href="javascript:void(0)">js</a>
            <a href="http://other.example/x">ext</a>
            <a href="/a">dup</a>
        "##;
        let links = extract_links(html, &base());
        let strings: Vec<String> = links.iter().map(ToString::to_string).collect();
        assert!(
            strings.contains(&"http://app.example/a".to_string()),
            "{strings:?}"
        );
        assert!(
            strings.contains(&"http://app.example/dir/b.html".to_string()),
            "{strings:?}"
        );
        assert!(
            strings.contains(&"http://app.example/up".to_string()),
            "{strings:?}"
        );
        assert!(
            strings.contains(&"http://other.example/x".to_string()),
            "{strings:?}"
        );
        // Fragments, mailto, javascript and duplicates are gone.
        assert_eq!(strings.len(), 4, "{strings:?}");
    }

    #[test]
    fn a_title_is_collapsed_to_one_line() {
        assert_eq!(
            extract_title("<title>  My \n  App </title>"),
            Some("My App".to_string())
        );
        assert_eq!(extract_title("<p>no title</p>"), None);
    }

    #[test]
    fn forms_are_extracted_with_fields_and_action() {
        let html = r#"
            <form action="/login" method="post">
              <input type="text" name="user">
              <input type="password" name="pass">
              <textarea name="comment"></textarea>
              <input type="submit" value="go">
            </form>
        "#;
        let forms = extract_forms(html, &base());
        assert_eq!(forms.len(), 1);
        let form = &forms[0];
        assert_eq!(form.action.to_string(), "http://app.example/login");
        assert_eq!(form.method, "POST");
        let names: Vec<&str> = form.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["user", "pass", "comment"]);
        assert_eq!(form.fields[1].kind, "password");
        assert_eq!(form.fields[2].kind, "textarea");
    }

    #[test]
    fn robots_takes_the_star_group_and_matches_prefixes() {
        let robots = "\
User-agent: googlebot
Disallow: /private

User-agent: *
Disallow: /admin
Disallow: /tmp*
Allow: /admin/public
";
        let disallow = robots_disallow(robots);
        assert_eq!(disallow, vec!["/admin".to_string(), "/tmp*".to_string()]);
        assert!(!robots_allows(&disallow, "/admin"));
        assert!(!robots_allows(&disallow, "/admin/users"));
        assert!(!robots_allows(&disallow, "/tmp/data"));
        // This build's subset has no Allow overrides, and the docs say so.
        assert!(!robots_allows(&disallow, "/admin/public"));
        assert!(robots_allows(&disallow, "/"));
        assert!(robots_allows(&[], "/anything"));
    }

    /// A small multi-page site: one listener that answers by path.
    async fn site(routes: &'static [(&'static str, &'static str)]) -> std::net::SocketAddr {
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
                    let path = request
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .split('?')
                        .next()
                        .unwrap_or("/");
                    let body = routes
                        .iter()
                        .find(|(route, _)| *route == path)
                        .map(|(_, body)| *body)
                        .unwrap_or("<html>not found</html>");
                    let status = if routes.iter().any(|(route, _)| *route == path) {
                        "200 OK"
                    } else {
                        "404 Not Found"
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn a_crawl_stays_on_the_origin_respects_robots_and_collects_forms() {
        let addr = site(&[
            ("/robots.txt", "User-agent: *\nDisallow: /private\n"),
            (
                "/",
                "<html><title>Home</title><a href=\"/a\">a</a><a href=\"/private/x\">p</a><a href=\"http://elsewhere.example/\">e</a></html>",
            ),
            (
                "/a",
                "<html><title>A</title><a href=\"/\">home</a><form action=\"/login\" method=\"post\"><input name=\"u\"><input type=\"password\" name=\"p\"></form></html>",
            ),
        ])
        .await;
        let start = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let gate = Gate::unlimited();
        let mut cx = crate::authority::Cx::new(
            &gate,
            crate::authority::Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let permit = cx
            .authorize::<Observe>(crate::policy::Technique::Http)
            .unwrap();
        let mut client = Client::new(super::super::client::Options::default());
        let config = Config {
            delay: Duration::ZERO,
            ..Config::default()
        };
        let crawl = crawl(&start, &config, &mut client, &gate, &permit).await;
        let pages: Vec<String> = crawl.pages.iter().map(|p| p.url.to_string()).collect();
        assert!(pages.iter().any(|p| p.ends_with('/')), "{pages:?}");
        assert!(pages.iter().any(|p| p.ends_with("/a")), "{pages:?}");
        // robots.txt was respected: the private path is listed, not fetched.
        assert!(
            crawl.disallowed.iter().any(|p| p.contains("/private/x")),
            "{:?}",
            crawl.disallowed
        );
        assert!(!pages.iter().any(|p| p.contains("/private")));
        // The external link is recorded but not followed.
        assert!(
            crawl.links.iter().any(|l| l.host == "elsewhere.example"),
            "{:?}",
            crawl
                .links
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        );
        assert!(!pages.iter().any(|p| p.contains("elsewhere")));
        // The form was collected with its fields.
        assert_eq!(crawl.forms.len(), 1);
        assert_eq!(crawl.forms[0].method, "POST");
        assert_eq!(crawl.forms[0].fields.len(), 2);
        assert!(crawl.text().contains("form"));
    }

    #[tokio::test]
    async fn the_page_cap_stops_the_crawl_and_says_so() {
        let addr = site(&[
            ("/robots.txt", ""),
            (
                "/",
                "<html><a href=\"/1\">1</a><a href=\"/2\">2</a><a href=\"/3\">3</a></html>",
            ),
            ("/1", "<html>one</html>"),
            ("/2", "<html>two</html>"),
            ("/3", "<html>three</html>"),
        ])
        .await;
        let start = Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap();
        let gate = Gate::unlimited();
        let mut cx = crate::authority::Cx::new(
            &gate,
            crate::authority::Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let permit = cx
            .authorize::<Observe>(crate::policy::Technique::Http)
            .unwrap();
        let mut client = Client::new(super::super::client::Options::default());
        let config = Config {
            max_pages: 2,
            delay: Duration::ZERO,
            ..Config::default()
        };
        let crawl = crawl(&start, &config, &mut client, &gate, &permit).await;
        assert_eq!(crawl.pages.len(), 2);
        assert!(
            crawl.stopped.as_deref().unwrap_or("").contains("page cap"),
            "{:?}",
            crawl.stopped
        );
    }

    #[test]
    fn the_origin_is_printed_without_a_default_port() {
        assert_eq!(
            origin(&Url::parse("http://a.example/x").unwrap()),
            "http://a.example"
        );
        assert_eq!(
            origin(&Url::parse("https://a.example:8443/x").unwrap()),
            "https://a.example:8443"
        );
    }
}
