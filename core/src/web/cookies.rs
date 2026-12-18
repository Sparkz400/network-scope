// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! A cookie jar for the web client (PLAN.md W6).
//!
//! Just enough to follow a session during a crawl: host-scoped cookies, `HttpOnly` respected
//! (they are only ever sent over HTTP, never to a script), `Secure` respected (never over plain
//! HTTP), the `Path` attribute respected (a cookie set for `/admin` is not sent to `/`), and an
//! explicit cap so a hostile server cannot grow the jar without bound.
use std::collections::BTreeMap;

/// The most cookies kept across all hosts.
pub const MAX_COOKIES: usize = 256;

/// One stored cookie.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    /// The `Path` attribute, or `/` when the header named none.
    pub path: String,
    pub secure: bool,
}

/// Cookies by host. A cookie is sent only to the host that set it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Jar {
    hosts: BTreeMap<String, Vec<Cookie>>,
    total: usize,
}

impl Jar {
    /// Stores the cookies from a response's `Set-Cookie` headers.
    pub fn store(&mut self, host: &str, set_cookies: &[String]) {
        for header in set_cookies {
            let header = header.trim();
            let (pair, attributes) = match header.split_once(';') {
                Some((pair, attributes)) => (pair, attributes),
                None => (header, ""),
            };
            let Some((name, value)) = pair.split_once('=') else {
                continue;
            };
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            let value = value.trim();
            // A cookie becomes part of the request's `Cookie` header, so a control byte here would
            // split the header. The value is server-controlled: refuse it at the door instead of
            // relying on the request layer to catch it later.
            if !safe_cookie(name, value) {
                continue;
            }
            let lower = attributes.to_ascii_lowercase();
            // A path is case-sensitive, so it comes from the original text and not from `lower`.
            let path = attribute_value(attributes, "path")
                .filter(|path| path.starts_with('/'))
                .unwrap_or_else(|| "/".to_string());
            if lower.contains("max-age=0") {
                self.remove(host, name, &path);
                continue;
            }
            let cookie = Cookie {
                name: name.to_string(),
                value: value.to_string(),
                path,
                secure: lower.contains("secure"),
            };
            // An update of a cookie already held is found *before* the cap is applied: a full jar
            // must still be able to refresh (and expire) the cookies it already has.
            let entry = self.hosts.entry(host.to_ascii_lowercase()).or_default();
            if let Some(existing) = entry
                .iter_mut()
                .find(|c| c.name == cookie.name && c.path == cookie.path)
            {
                *existing = cookie;
                continue;
            }
            if self.total >= MAX_COOKIES {
                return;
            }
            entry.push(cookie);
            self.total += 1;
        }
    }
    fn remove(&mut self, host: &str, name: &str, path: &str) {
        let key = host.to_ascii_lowercase();
        if let Some(entry) = self.hosts.get_mut(&key) {
            let before = entry.len();
            entry.retain(|c| !(c.name == name && c.path == path));
            self.total -= before - entry.len();
        }
    }
    /// The `Cookie` header value for a request, or `None` when there is nothing to send.
    pub fn header(&self, host: &str, path: &str, secure: bool) -> Option<String> {
        let entry = self.hosts.get(&host.to_ascii_lowercase())?;
        let path = if path.is_empty() { "/" } else { path };
        let pairs: Vec<String> = entry
            .iter()
            .filter(|c| (secure || !c.secure) && path_matches(&c.path, path))
            // Defence in depth: a jar built by another path (or in a future version) must not be
            // able to put a control byte into the header either.
            .filter(|c| safe_cookie(&c.name, &c.value))
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        if pairs.is_empty() {
            None
        } else {
            Some(pairs.join("; "))
        }
    }
    /// How many cookies are stored (for the report and the tests).
    pub fn len(&self) -> usize {
        self.total
    }
    pub fn is_empty(&self) -> bool {
        self.total == 0
    }
}

/// True for the name/value shapes that can be joined into one `Cookie` header safely.
///
/// A control byte in either part would end the header line; `;`, `,` and `=` in the value would
/// forge another cookie pair; whitespace in the name is not an RFC 6265 cookie name at all.
fn safe_cookie(name: &str, value: &str) -> bool {
    let bad_byte = |text: &str| text.chars().any(|c| c.is_control() || c == '\u{7f}');
    !name.is_empty()
        && !bad_byte(name)
        && !bad_byte(value)
        && !name.contains([';', ',', '=', ' '])
        && !value.contains([';', ','])
}

/// One attribute value from a `Set-Cookie` attribute string, compared case-insensitively.
fn attribute_value(attributes: &str, wanted: &str) -> Option<String> {
    for attribute in attributes.split(';') {
        let Some((name, value)) = attribute.trim().split_once('=') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case(wanted) {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// RFC 6265 path matching: the cookie path is a prefix and the boundary is a `/`.
fn path_matches(cookie_path: &str, request_path: &str) -> bool {
    if cookie_path == "/" || cookie_path.is_empty() {
        return true;
    }
    if request_path == cookie_path {
        return true;
    }
    match request_path.strip_prefix(cookie_path) {
        Some(rest) => cookie_path.ends_with('/') || rest.starts_with('/'),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cookie_is_stored_and_sent_back_to_its_own_host_only() {
        let mut jar = Jar::default();
        jar.store("a.example", &["sid=abc; Path=/; HttpOnly".to_string()]);
        assert_eq!(jar.len(), 1);
        assert_eq!(jar.header("a.example", "/", false).unwrap(), "sid=abc");
        assert!(jar.header("b.example", "/", false).is_none());
    }

    #[test]
    fn a_secure_cookie_is_not_sent_over_plain_http() {
        let mut jar = Jar::default();
        jar.store("a.example", &["sid=abc; Secure".to_string()]);
        assert!(jar.header("a.example", "/", false).is_none());
        assert_eq!(jar.header("a.example", "/", true).unwrap(), "sid=abc");
    }

    #[test]
    fn a_second_cookie_with_the_same_name_replaces_the_first() {
        let mut jar = Jar::default();
        jar.store("a.example", &["sid=one".to_string()]);
        jar.store("a.example", &["sid=two".to_string()]);
        assert_eq!(jar.len(), 1);
        assert_eq!(jar.header("a.example", "/", false).unwrap(), "sid=two");
    }

    #[test]
    fn max_age_zero_removes_the_cookie() {
        let mut jar = Jar::default();
        jar.store("a.example", &["sid=one".to_string()]);
        jar.store("a.example", &["sid=gone; Max-Age=0".to_string()]);
        assert!(jar.is_empty());
    }

    #[test]
    fn the_jar_is_capped() {
        let mut jar = Jar::default();
        for i in 0..(MAX_COOKIES + 20) {
            jar.store("a.example", &[format!("c{i}=v")]);
        }
        assert_eq!(jar.len(), MAX_COOKIES);
    }

    #[test]
    fn a_cookie_is_sent_only_under_its_path() {
        let mut jar = Jar::default();
        jar.store("a.example", &["sid=abc; Path=/app".to_string()]);
        assert_eq!(jar.header("a.example", "/app", false).unwrap(), "sid=abc");
        assert_eq!(
            jar.header("a.example", "/app/dashboard", false).unwrap(),
            "sid=abc"
        );
        assert!(jar.header("a.example", "/", false).is_none());
        assert!(
            jar.header("a.example", "/apple", false).is_none(),
            "a shared string prefix is not a path match"
        );
        // The same name on another path is a different cookie, and both can be sent.
        jar.store("a.example", &["sid=root; Path=/".to_string()]);
        assert_eq!(jar.len(), 2);
        assert_eq!(jar.header("a.example", "/", false).unwrap(), "sid=root");
        assert_eq!(
            jar.header("a.example", "/app", false).unwrap(),
            "sid=abc; sid=root"
        );
    }

    #[test]
    fn the_path_defaults_to_the_root() {
        let mut jar = Jar::default();
        jar.store("a.example", &["sid=abc".to_string()]);
        assert_eq!(
            jar.header("a.example", "/anything/at/all", false).unwrap(),
            "sid=abc"
        );
    }

    #[test]
    fn a_cookie_that_would_split_the_header_is_not_stored() {
        let mut jar = Jar::default();
        // The value carries a bare LF: on the wire that would start a second header line.
        jar.store("a.example", &["sid=abc\nX-Injected: yes".to_string()]);
        assert!(jar.is_empty(), "{jar:?}");
        assert!(jar.header("a.example", "/", false).is_none());
        // A CR, a DEL and a semicolon (which would forge a second cookie pair) are the same case.
        for hostile in ["sid=abc\rX: y", "sid=abc\u{7f}", "si\nd=abc"] {
            jar.store("a.example", &[hostile.to_string()]);
            assert!(jar.is_empty(), "{hostile:?} was stored: {jar:?}");
        }
        // A `;` in the header is the attribute separator, not a second cookie: only the pair before
        // it is stored, and the unknown attribute is dropped.
        jar.store("a.example", &["sid=a; admin=1".to_string()]);
        assert_eq!(jar.len(), 1);
        assert_eq!(jar.header("a.example", "/", false).unwrap(), "sid=a");
        jar = Jar::default();
        // The legitimate cookie still goes through.
        jar.store("a.example", &["sid=abc".to_string()]);
        assert_eq!(jar.header("a.example", "/", false).unwrap(), "sid=abc");
    }

    #[test]
    fn a_full_jar_still_updates_and_expires_what_it_holds() {
        let mut jar = Jar::default();
        for i in 0..MAX_COOKIES {
            jar.store("a.example", &[format!("c{i}=v")]);
        }
        assert_eq!(jar.len(), MAX_COOKIES);
        // A new cookie is refused, but an update of a held one is not a new cookie.
        jar.store("a.example", &["extra=v".to_string()]);
        assert_eq!(jar.len(), MAX_COOKIES, "the cap holds");
        jar.store("a.example", &["c0=updated; Path=/".to_string()]);
        assert_eq!(jar.len(), MAX_COOKIES);
        assert!(
            jar.header("a.example", "/", false)
                .unwrap()
                .contains("c0=updated"),
            "the update must be applied even at the cap"
        );
        // Expiry must work at the cap too.
        jar.store("a.example", &["c1=gone; Max-Age=0".to_string()]);
        assert_eq!(jar.len(), MAX_COOKIES - 1);
        assert!(
            !jar.header("a.example", "/", false)
                .unwrap()
                .contains("c1=v"),
            "the expired cookie is no longer sent"
        );
    }

    #[test]
    fn malformed_headers_are_ignored_not_panicked_on() {
        let mut jar = Jar::default();
        for header in ["", "novalue", "=x", "; ;"] {
            jar.store("a.example", &[header.to_string()]);
        }
        assert!(jar.is_empty());
    }
}
