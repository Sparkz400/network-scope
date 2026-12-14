// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Opt-in credential capture (PLAN.md W5, D6): the one place a secret is deliberately kept.
//!
//! Detection is the default and captures nothing. This module is the exception the plan chose to
//! keep — a captured AS-REP it is the material an offline crack consumes — and it is designed so
//! that the exception cannot leak:
//!
//! - it only runs when the operator asked for it (`--capture-hashes`);
//! - it never writes the blob to a plain file: it goes straight into an engagement vault container,
//!   in memory, at a tier that stores content (a hash-only tier would make the capture pointless);
//! - it prints **that** something was captured and **where**, never the bytes: not to stdout, not to
//!   the text report, and not into JSON (which carries a count).
//!
//! The remaining risk is the vault passphrase and the operator's own handling of the container, and
//! the report says so.
use crate::vault::{self, Receipt, SealOptions, Tier};
use std::path::Path;

/// One captured blob.
#[derive(Clone, PartialEq, Eq)]
pub struct Capture {
    /// The principal the KDC answered about.
    pub principal: String,
    /// The realm.
    pub realm: String,
    /// The AS-REP bytes as they came back from the KDC.
    pub blob: Vec<u8>,
}

impl std::fmt::Debug for Capture {
    /// The blob is a credential: the debug form never shows it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Capture")
            .field("principal", &self.principal)
            .field("realm", &self.realm)
            .field(
                "blob",
                &format_args!("<{} bytes redacted>", self.blob.len()),
            )
            .finish()
    }
}

impl Capture {
    /// The file name inside the container.
    pub fn file_name(&self) -> String {
        let safe: String = self
            .principal
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        format!("{}.asrep.der", safe)
    }
}

/// Why a capture could not be stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The tier does not store content, so the capture would be useless.
    Tier(Tier),
    /// The vault could not be written.
    Vault(String),
}

impl Refusal {
    pub fn explain(&self) -> String {
        match self {
            Self::Tier(tier) => format!(
                "tier {} stores {}; a captured blob is only useful at tier 0 (full content). \
                 Capture without content is a receipt, not a hash",
                tier.id(),
                tier.describe()
            ),
            Self::Vault(reason) => format!("the capture could not be sealed: {reason}"),
        }
    }
}

/// Seals the captures into one vault container.
///
/// This is the only function that writes a captured blob anywhere, and it writes it encrypted.
pub fn seal(
    captures: &[Capture],
    path: &Path,
    passphrase: &str,
    engagement: &str,
    tier: Tier,
) -> Result<Receipt, Refusal> {
    if !tier.stores_content() {
        return Err(Refusal::Tier(tier));
    }
    let named: Vec<(String, Vec<u8>)> = captures
        .iter()
        .map(|capture| (capture.file_name(), capture.blob.clone()))
        .collect();
    let options = SealOptions {
        engagement: engagement.to_string(),
        tier,
        expires: None,
    };
    vault::seal_memory(&named, path, passphrase, &options).map_err(Refusal::Vault)
}

/// What a capture run reports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The principals whose blob was sealed.
    pub principals: Vec<String>,
    /// Where the container is (the path is not a secret; the contents are).
    pub path: Option<String>,
    /// The SHA-256 prefix of the container, so a later run can tell which file this was.
    pub digest: Option<String>,
}

impl Report {
    pub fn count(&self) -> usize {
        self.principals.len()
    }
    /// The sentence the text report carries. It names the count and the file, never the bytes.
    pub fn text(&self) -> String {
        match &self.path {
            None => "No hash was captured.".to_string(),
            Some(path) => format!(
                "Captured {} AS-REP blob(s) into {path} (digest {}). The blobs are not in this \
                 output and must be cracked from the container with its passphrase.",
                self.count(),
                self.digest.as_deref().unwrap_or("unknown")
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture(principal: &str, blob: &[u8]) -> Capture {
        Capture {
            principal: principal.into(),
            realm: "CORP.LOCAL".into(),
            blob: blob.to_vec(),
        }
    }

    #[test]
    fn the_debug_form_never_shows_the_blob() {
        let capture = capture("alice", b"SECRET-AS-REP-BYTES");
        let debug = format!("{capture:?}");
        assert!(!debug.contains("SECRET"), "{debug}");
        assert!(debug.contains("redacted"), "{debug}");
        assert!(debug.contains("alice"), "{debug}");
    }

    #[test]
    fn a_principal_is_made_safe_for_a_file_name() {
        assert_eq!(capture("alice", b"").file_name(), "alice.asrep.der");
        // A principal with path separators cannot escape the container's flat namespace.
        assert_eq!(
            capture("../../etc/passwd", b"").file_name(),
            ".._.._etc_passwd.asrep.der"
        );
    }

    #[test]
    fn a_hash_only_tier_is_refused_with_the_reason() {
        let captures = [capture("alice", b"blob")];
        let dir = std::env::temp_dir().join(format!("ns-capture-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engagement.nsvault");
        for tier in [Tier::T2, Tier::T3] {
            let refusal = seal(&captures, &path, "pass", "ACME", tier).unwrap_err();
            assert!(matches!(refusal, Refusal::Tier(_)), "{refusal:?}");
            assert!(refusal.explain().contains("only useful at tier 0"));
            assert!(
                !path.exists(),
                "nothing may be written when sealing is refused"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_capture_is_sealed_and_can_be_opened_again() {
        let captures = [
            capture("alice", b"SECRET-AS-REP-BYTES"),
            capture("bob", b"another"),
        ];
        let dir = std::env::temp_dir().join(format!("ns-capture-ok-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engagement.nsvault");
        let receipt = seal(&captures, &path, "correct horse", "ACME", Tier::T0).unwrap();
        assert_eq!(receipt.files, 2);
        assert_eq!(receipt.stored, 2);
        // The blob is not in the file: the container is encrypted.
        let raw = std::fs::read(&path).unwrap();
        assert!(
            !raw.windows(b"SECRET".len()).any(|w| w == b"SECRET"),
            "the blob must not be readable in the container"
        );
        // And it is there, behind the passphrase.
        let opened = vault::open(&path, "correct horse").unwrap();
        let names: Vec<&str> = opened.files.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"alice.asrep.der"), "{names:?}");
        assert!(names.contains(&"bob.asrep.der"), "{names:?}");
        let alice = opened
            .files
            .iter()
            .find(|(n, _)| n == "alice.asrep.der")
            .unwrap();
        assert_eq!(alice.1, b"SECRET-AS-REP-BYTES");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_report_states_the_count_and_the_path_but_never_the_bytes() {
        let report = Report {
            principals: vec!["alice".into()],
            path: Some("engagement.nsvault".into()),
            digest: Some("abcd1234".into()),
        };
        let text = report.text();
        assert!(text.contains("Captured 1 AS-REP blob(s)"), "{text}");
        assert!(text.contains("engagement.nsvault"), "{text}");
        assert!(text.contains("not in this output"), "{text}");
        assert_eq!(report.count(), 1);
        assert!(Report::default().text().contains("No hash was captured"));
    }
}
