// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! A cookie jar for the web client (PLAN.md W6).
//!
//! Just enough to follow a session during a crawl: host-scoped cookies, `HttpOnly` respected
//! (they are only ever sent over HTTP, never to a script), `Secure` respected (never over plain
//! HTTP), and an explicit cap so a hostile server cannot grow the jar without bound.
use std::collections::BTreeMap;

/// The most cookies kept across all hosts.
pub const MAX_COOKIES: usize = 256;

/// One stored cookie.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    pub value: String,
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
            let Some((pair, attributes)) = header.split_once(';').or(Some((header.as_str(), "")))
            else {
                continue;
            };
            let Some((name, value)) = pair.split_once('=') else {
                continue;
            };
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            let attributes = attributes.to_ascii_lowercase();
            if attributes.contains("max-age=0") {
                self.remove(host, name);
                continue;
            }
            if self.total >= MAX_COOKIES {
                return;
            }
            let cookie = Cookie {
                name: name.to_string(),
                value: value.trim().to_string(),
                secure: attributes.contains("secure"),
            };
            let entry = self.hosts.entry(host.to_ascii_lowercase()).or_default();
            if let Some(existing) = entry.iter_mut().find(|c| c.name == name) {
                *existing = cookie;
            } else {
                entry.push(cookie);
                self.total += 1;
            }
        }
    }
    fn remove(&mut self, host: &str, name: &str) {
        let key = host.to_ascii_lowercase();
        if let Some(entry) = self.hosts.get_mut(&key) {
            let before = entry.len();
            entry.retain(|c| c.name != name);
            self.total -= before - entry.len();
        }
    }
    /// The `Cookie` header value for a request, or `None` when there is nothing to send.
    pub fn header(&self, host: &str, secure: bool) -> Option<String> {
        let entry = self.hosts.get(&host.to_ascii_lowercase())?;
        let pairs: Vec<String> = entry
            .iter()
            .filter(|c| secure || !c.secure)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cookie_is_stored_and_sent_back_to_its_own_host_only() {
        let mut jar = Jar::default();
        jar.store("a.example", &["sid=abc; Path=/; HttpOnly".to_string()]);
        assert_eq!(jar.len(), 1);
        assert_eq!(jar.header("a.example", false).unwrap(), "sid=abc");
        assert!(jar.header("b.example", false).is_none());
    }

    #[test]
    fn a_secure_cookie_is_not_sent_over_plain_http() {
        let mut jar = Jar::default();
        jar.store("a.example", &["sid=abc; Secure".to_string()]);
        assert!(jar.header("a.example", false).is_none());
        assert_eq!(jar.header("a.example", true).unwrap(), "sid=abc");
    }

    #[test]
    fn a_second_cookie_with_the_same_name_replaces_the_first() {
        let mut jar = Jar::default();
        jar.store("a.example", &["sid=one".to_string()]);
        jar.store("a.example", &["sid=two".to_string()]);
        assert_eq!(jar.len(), 1);
        assert_eq!(jar.header("a.example", false).unwrap(), "sid=two");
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
    fn malformed_headers_are_ignored_not_panicked_on() {
        let mut jar = Jar::default();
        for header in ["", "novalue", "=x", "; ;"] {
            jar.store("a.example", &[header.to_string()]);
        }
        assert!(jar.is_empty());
    }
}
