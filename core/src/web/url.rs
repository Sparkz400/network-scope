// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! URLs: the small parser the web plane needs (PLAN.md W6).
//!
//! Absolute URLs only, plus the relative resolution a redirect needs. It is deliberately not a
//! general URL implementation: no `data:`, no userinfo, no percent-decoding of the path (the server
//! receives what the caller wrote), and the fragment is dropped because it never reaches a server.
use std::fmt;

/// The two schemes the web client speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub const fn id(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// An absolute URL.
///
/// Serialised as its text form, so a JSON export of a crawl contains URLs a person can click.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub scheme: Scheme,
    /// The host as written, without brackets for IPv6.
    pub host: String,
    pub port: u16,
    /// Always starts with `/`.
    pub path: String,
    /// Without the leading `?`.
    pub query: String,
}

impl Url {
    /// Parses an absolute `http://` or `https://` URL.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (scheme, rest) = if let Some(rest) = text.strip_prefix("https://") {
            (Scheme::Https, rest)
        } else if let Some(rest) = text.strip_prefix("http://") {
            (Scheme::Http, rest)
        } else {
            return Err(format!("{text} is not an absolute http:// or https:// URL"));
        };
        // Drop the fragment: it never reaches the server.
        let rest = rest.split('#').next().unwrap_or(rest);
        // The authority ends at the first `/`, `?` (or `#`, already dropped). `http://host?x=1` has
        // no path at all, and its query must not be read as part of the host.
        let split = rest.find(['/', '?']);
        let (authority, path_and_query) = match split {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, ""),
        };
        if authority.is_empty() {
            return Err(format!("{text} has no host"));
        }
        // A CR/LF (or any other control byte, or a space) in the authority is how a URL smuggles a
        // second header or a second request line; it is refused here and again in `Client::fetch`.
        reject_unsafe(authority, &format!("the authority of {text}"))?;
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let Some((host, rest)) = bracketed.split_once(']') else {
                return Err(format!("{text} has an unterminated IPv6 literal"));
            };
            match rest.strip_prefix(':') {
                Some(port) => (host.to_string(), parse_port(port, text)?),
                None => (host.to_string(), scheme.default_port()),
            }
        } else if let Some((host, port)) = authority.rsplit_once(':') {
            // A colon in the authority means a port unless the host is a bare IPv6 (which must be
            // bracketed), so this split is safe.
            (host.to_string(), parse_port(port, text)?)
        } else {
            (authority.to_string(), scheme.default_port())
        };
        if host.is_empty() {
            return Err(format!("{text} has no host"));
        }
        reject_unsafe(&host, &format!("the host of {text}"))?;
        let (path, query) = match path_and_query.split_once('?') {
            Some((path, query)) => (path.to_string(), query.to_string()),
            None => (path_and_query.to_string(), String::new()),
        };
        reject_unsafe(&path, &format!("the path of {text}"))?;
        reject_unsafe(&query, &format!("the query of {text}"))?;
        Ok(Self {
            scheme,
            host,
            port,
            // Dot segments are resolved here, not only on relative references: otherwise a link
            // such as `/public/../private/x` would reach the server with its meaning intact while
            // `robots.txt` prefix matching saw the harmless `/public/...` form.
            path: normalize_path(&path),
            query,
        })
    }
    /// Resolves a `Location` header against this URL.
    pub fn join(&self, reference: &str) -> Result<Self, String> {
        let reference = reference.trim();
        if reference.is_empty() {
            return Ok(self.clone());
        }
        // Absolute.
        if reference.starts_with("http://") || reference.starts_with("https://") {
            return Self::parse(reference);
        }
        // Scheme-relative.
        if let Some(rest) = reference.strip_prefix("//") {
            return Self::parse(&format!("{}://{rest}", self.scheme.id()));
        }
        // A fragment-only reference stays on the same URL.
        if reference.starts_with('#') {
            return Ok(self.clone());
        }
        // Drop a fragment from a relative reference.
        let reference = reference.split('#').next().unwrap_or(reference);
        // A relative reference ends up in the path or the query, so it is held to the same rule as
        // an absolute URL: no control bytes, no spaces. `Location: /next\nX-Injected: 1` is the
        // reason this check exists.
        reject_unsafe(reference, "the redirect reference")?;
        let mut next = self.clone();
        if let Some(rest) = reference.strip_prefix('/') {
            let (path, query) = match rest.split_once('?') {
                Some((path, query)) => (format!("/{path}"), query.to_string()),
                None => (format!("/{rest}"), String::new()),
            };
            // Same normalisation as `parse`: `/public/../private/x` is `/private/x` on the wire.
            next.path = normalize_path(&path);
            next.query = query;
            return Ok(next);
        }
        // Query only.
        if let Some(query) = reference.strip_prefix('?') {
            next.query = query.to_string();
            return Ok(next);
        }
        // Relative path: replace the last segment.
        let base = match self.path.rfind('/') {
            Some(at) => &self.path[..=at],
            None => "/",
        };
        let (path, query) = match reference.split_once('?') {
            Some((path, query)) => (path, query.to_string()),
            None => (reference, String::new()),
        };
        next.path = normalize_path(&format!("{base}{path}"));
        next.query = query;
        Ok(next)
    }
    /// The request target: path plus query.
    pub fn request_target(&self) -> String {
        if self.query.is_empty() {
            self.path.clone()
        } else {
            format!("{}?{}", self.path, self.query)
        }
    }
    /// The `Host` header, without the port when it is the scheme's default.
    pub fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == self.scheme.default_port() {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// True for the bytes that cannot appear in a request target or an authority: C0 controls, DEL and
/// a space. They are how a URL turns into an injected request line or header.
fn unsafe_char(text: &str) -> Option<char> {
    text.chars().find(|c| c.is_ascii_control() || *c == ' ')
}

/// Refuses a URL part that carries a control character or a space.
fn reject_unsafe(text: &str, what: &str) -> Result<(), String> {
    match unsafe_char(text) {
        Some(c) => Err(format!(
            "{what} contains {c:?}, a control character or a space; refusing to build a request \
             from it"
        )),
        None => Ok(()),
    }
}

fn parse_port(text: &str, whole: &str) -> Result<u16, String> {
    let port: u16 = text
        .parse()
        .map_err(|_| format!("{whole} does not name a port between 1 and 65535"))?;
    if port == 0 {
        return Err(format!("{whole} names port 0"));
    }
    Ok(port)
}

/// Resolves `.` and `..` segments in an absolute path.
///
/// A server percent-decodes the request target before it routes it, so `%2e` and `%2e%2e` are the
/// same segments as `.` and `..`. Resolving them here means the path the robot rules are matched
/// against is the path the server would serve — otherwise `/public/%2e%2e/private/x` would slip
/// past a `Disallow: /private` prefix.
pub(crate) fn normalize_path(path: &str) -> String {
    let trailing = path.len() > 1 && path.ends_with('/');
    let mut out: Vec<&str> = vec![];
    for segment in path.split('/') {
        let lower = segment.to_ascii_lowercase();
        let decoded = match lower.as_str() {
            "%2e" => ".",
            "%2e%2e" | ".%2e" | "%2e." => "..",
            _ => segment,
        };
        match decoded {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    let mut result = format!("/{}", out.join("/"));
    if trailing && !out.is_empty() {
        result.push('/');
    }
    result
}

impl serde::Serialize for Url {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for Url {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Url::parse(&text).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}://{}{}",
            self.scheme.id(),
            self.host_header(),
            self.request_target()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_urls_parse_with_and_without_ports() {
        let url = Url::parse("https://example.com").unwrap();
        assert_eq!(url.scheme, Scheme::Https);
        assert_eq!(url.host, "example.com");
        assert_eq!(url.port, 443);
        assert_eq!(url.path, "/");
        assert_eq!(url.to_string(), "https://example.com/");
        let url = Url::parse("http://10.0.0.5:8080/app?x=1#frag").unwrap();
        assert_eq!(url.port, 8080);
        assert_eq!(url.path, "/app");
        assert_eq!(url.query, "x=1");
        assert_eq!(url.request_target(), "/app?x=1");
        assert_eq!(url.host_header(), "10.0.0.5:8080");
    }

    #[test]
    fn ipv6_hosts_are_bracketed_in_the_host_header() {
        let url = Url::parse("http://[::1]:8000/").unwrap();
        assert_eq!(url.host, "::1");
        assert_eq!(url.host_header(), "[::1]:8000");
    }

    #[test]
    fn only_http_urls_are_accepted() {
        for bad in [
            "ftp://x/",
            "example.com",
            "http://",
            "http://:80/",
            "http://x:0/",
            "http://x:notaport/",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad} should not parse");
        }
    }

    #[test]
    fn relative_references_resolve_like_a_browser() {
        let base = Url::parse("https://h.example/a/b/c?q=1").unwrap();
        assert_eq!(base.join("/x").unwrap().to_string(), "https://h.example/x");
        assert_eq!(
            base.join("?z=2").unwrap().to_string(),
            "https://h.example/a/b/c?z=2"
        );
        assert_eq!(base.join("d").unwrap().path, "/a/b/d");
        assert_eq!(base.join("../d").unwrap().path, "/a/d");
        assert_eq!(
            base.join("//other.example/p").unwrap().host,
            "other.example"
        );
        assert_eq!(
            base.join("http://x.example/").unwrap().to_string(),
            "http://x.example/"
        );
        // A fragment-only reference stays on the same URL.
        assert_eq!(base.join("#frag").unwrap().to_string(), base.to_string());
    }

    #[test]
    fn a_trailing_slash_is_preserved() {
        let base = Url::parse("http://h/a/b/").unwrap();
        assert_eq!(base.join("c").unwrap().path, "/a/b/c");
        assert_eq!(base.join(".").unwrap().path, "/a/b");
    }

    #[test]
    fn normalisation_removes_dot_segments() {
        assert_eq!(normalize_path("/a/./b/../c"), "/a/c");
        assert_eq!(normalize_path("/../x"), "/x");
        assert_eq!(normalize_path("/"), "/");
        // A server decodes the target before routing it, so the encoded forms are the same
        // segments; resolving them here is what keeps robots matching honest.
        assert_eq!(normalize_path("/public/%2e%2e/private/x"), "/private/x");
        assert_eq!(normalize_path("/a/%2E/b"), "/a/b");
    }

    #[test]
    fn a_url_without_a_path_keeps_its_query() {
        // The bug this pins: the query used to be read as part of the host.
        let url = Url::parse("http://example.com?x=1").unwrap();
        assert_eq!(url.host, "example.com");
        assert_eq!(url.port, 80);
        assert_eq!(url.path, "/");
        assert_eq!(url.query, "x=1");
        assert_eq!(url.request_target(), "/?x=1");
        assert_eq!(url.to_string(), "http://example.com/?x=1");
        // The same, with a port and a fragment.
        let url = Url::parse("https://example.com:8443?a=b#frag").unwrap();
        assert_eq!(url.host, "example.com");
        assert_eq!(url.port, 8443);
        assert_eq!(url.path, "/");
        assert_eq!(url.query, "a=b");
    }

    #[test]
    fn control_characters_and_spaces_are_refused_in_every_part() {
        for bad in [
            "http://example.com/a b",
            "http://example.com/\r\nX-Injected: 1",
            "http://example.com/\nX-Injected: 1",
            "http://example.com/\0",
            "http://example.com/a?x=1\r\nX-Injected: 1",
            "http://exa mple.com/",
            "http://example.com/\u{7f}",
        ] {
            let err = Url::parse(bad).unwrap_err();
            assert!(
                err.contains("control character or a space"),
                "{bad:?} was not refused cleanly: {err}"
            );
        }
        // A relative reference cannot carry one into the path or the query either.
        let base = Url::parse("https://h.example/a").unwrap();
        for bad in ["/x\r\nY: z", "x y", "?q=a b", "/a\tb"] {
            assert!(base.join(bad).is_err(), "{bad:?} should not join");
        }
        // A clean reference still joins.
        assert_eq!(
            base.join("/ok?q=1").unwrap().to_string(),
            "https://h.example/ok?q=1"
        );
    }

    #[test]
    fn dot_segments_are_normalised_on_parse_and_on_a_rooted_reference() {
        let url = Url::parse("http://h.example/public/../private/secret").unwrap();
        assert_eq!(url.path, "/private/secret");
        assert_eq!(
            url.to_string(),
            "http://h.example/private/secret",
            "the server must receive the normalised form"
        );
        let base = Url::parse("http://h.example/").unwrap();
        let joined = base.join("/public/../private/x?y=1").unwrap();
        assert_eq!(joined.path, "/private/x");
        assert_eq!(joined.query, "y=1");
    }
}
