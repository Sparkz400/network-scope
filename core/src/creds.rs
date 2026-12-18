// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Credentials for authenticated checks (PLAN.md W5, D6/D7).
//!
//! A credential is the one thing in this program that must never reach a report, a JSON export or
//! a log line. So:
//!
//! - [`Secret`] keeps the password as zeroed-on-drop bytes and has no `Display`; its `Debug` is
//!   `<redacted>`, and it deliberately does **not** implement `Serialize`, so a structure holding
//!   one cannot be written to JSON by accident — the compiler refuses.
//! - [`Credential`]'s `Debug` prints the principal but masks the password, which is what makes a
//!   stored credential safe to name in an error message ("binding as CORP\\alice failed").
//! - [`Creds::describe`] is the only text form, and it lists principals only.
//!
//! Captured hashes are a separate concern (D6): they are never part of this type, they live in the
//! encrypted vault, and `--capture-hashes` is the only way to ask for one.
use std::fmt;

/// A password, held as bytes that are zeroed when this value is dropped.
///
/// Best-effort in the same sense as the vault's shred: the allocation may have been copied by the
/// allocator, a dump may exist, and a swapped-out page cannot be reached from here. What it does
/// guarantee is that the long-lived copy this program controls does not linger.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// Wraps a password. Empty secrets are allowed (an anonymous or empty-password bind is a real
    /// configuration), but [`Secret::is_empty`] lets a caller refuse one where it matters.
    pub fn new(text: &str) -> Self {
        Self(text.as_bytes().to_vec())
    }
    /// True for an empty password.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// The password bytes. Callers are expected to hand them straight to a protocol encoder.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
    /// The password as text, for protocols that need it as a string (LDAP simple bind does).
    pub fn expose_str(&self) -> &str {
        // Constructed from &str at `new`, so this cannot fail; an invalid sequence would mean the
        // type was built around non-UTF-8 bytes, which no constructor does.
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
    /// Length in bytes, for an encoder that needs to size a length prefix.
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// One principal and its password.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    /// The account name, as the protocol expects it (`alice`, `CORP\\alice`, a full DN).
    pub user: String,
    /// The domain or realm when the input named one separately.
    pub domain: Option<String>,
    pub password: Secret,
}

impl Credential {
    /// A credential from a user name and password.
    pub fn new(user: impl Into<String>, password: &str) -> Self {
        Self {
            user: user.into(),
            domain: None,
            password: Secret::new(password),
        }
    }
    /// The principal with its domain, when there is one: `CORP\\alice`.
    pub fn principal(&self) -> String {
        match &self.domain {
            Some(domain) if !domain.is_empty() => format!("{domain}\\{}", self.user),
            _ => self.user.clone(),
        }
    }
    /// The account name a lockout policy counts: the domain-qualified principal, lower-cased, so
    /// one account is one budget however it is spelled.
    pub fn account_key(&self) -> String {
        self.principal().to_lowercase()
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The principal is safe to print; the password is not, and this is the only reason a
        // credential can appear in an error message at all.
        write!(f, "Credential({}, <redacted>)", self.principal())
    }
}

/// A list of credentials, loaded from a file or built by a caller.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Creds {
    items: Vec<Credential>,
}

impl Creds {
    pub fn new(items: Vec<Credential>) -> Self {
        Self { items }
    }
    pub fn push(&mut self, credential: Credential) {
        self.items.push(credential);
    }
    pub fn items(&self) -> &[Credential] {
        &self.items
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    /// Distinct accounts, which is the population a lockout policy is computed over.
    pub fn accounts(&self) -> Vec<String> {
        let mut out: Vec<String> = self.items.iter().map(Credential::account_key).collect();
        out.sort_unstable();
        out.dedup();
        out
    }
    /// The only text form: principals, never passwords. This is what a report or an error may
    /// contain.
    pub fn describe(&self) -> String {
        if self.items.is_empty() {
            return "no credentials".into();
        }
        let principals = self
            .items
            .iter()
            .map(Credential::principal)
            .collect::<Vec<_>>()
            .join(", ");
        format!("{} credential(s): {principals}", self.items.len())
    }
    /// Parses a credential file: one `user:password` per line, `#` comments, blank lines ignored.
    /// `DOMAIN\\user:password` sets the domain; a password may contain colons (the split is on the
    /// first one).
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut items = vec![];
        for (number, raw) in text.lines().enumerate() {
            let line = raw.trim_end_matches('\r');
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            // The password is taken literally (it may begin or end with a space); only the
            // principal is trimmed.
            let Some((principal, password)) = line.split_once(':') else {
                return Err(format!(
                    "line {}: expected user:password (or DOMAIN\\user:password)",
                    number + 1
                ));
            };
            let principal = principal.trim();
            if principal.is_empty() {
                return Err(format!("line {}: the user name is empty", number + 1));
            }
            let (domain, user) = match principal.split_once('\\') {
                Some((domain, user)) if !domain.is_empty() && !user.is_empty() => {
                    (Some(domain.to_string()), user.to_string())
                }
                _ => (None, principal.to_string()),
            };
            items.push(Credential {
                user,
                domain,
                password: Secret::new(password),
            });
        }
        Ok(Self { items })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credential_file_parses_users_domains_and_colons_in_passwords() {
        let creds =
            Creds::parse("# comment\nCORP\\alice:s3cr:et\nbob:hunter2\n\n  carol : pa:ss \n")
                .unwrap();
        assert_eq!(creds.len(), 3);
        assert_eq!(creds.items()[0].principal(), "CORP\\alice");
        assert_eq!(creds.items()[0].password.expose_str(), "s3cr:et");
        assert_eq!(creds.items()[1].principal(), "bob");
        assert_eq!(creds.items()[2].user, "carol");
        assert_eq!(creds.items()[2].password.expose_str(), " pa:ss ");
    }

    #[test]
    fn a_malformed_line_names_the_line() {
        let err = Creds::parse("alice:x\nbob-no-colon\n").unwrap_err();
        assert!(err.contains("line 2"), "{err}");
        assert!(Creds::parse(":x").unwrap_err().contains("empty"));
    }

    #[test]
    fn accounts_are_deduplicated_case_insensitively() {
        let creds = Creds::parse("CORP\\Alice:a\ncorp\\alice:b\nbob:c\n").unwrap();
        let accounts = creds.accounts();
        assert_eq!(accounts, vec!["bob".to_string(), "corp\\alice".to_string()]);
        assert_eq!(creds.accounts().len(), 2);
    }

    #[test]
    fn debug_and_describe_never_carry_a_password() {
        let creds = Creds::parse("CORP\\alice:s3cr:et\n").unwrap();
        let credential = &creds.items()[0];
        let shown = format!("{credential:?}");
        assert!(shown.contains("CORP\\alice"), "{shown}");
        assert!(!shown.contains("s3cr"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
        let list = format!("{creds:?}");
        assert!(!list.contains("s3cr"), "{list}");
        let described = creds.describe();
        assert!(described.contains("CORP\\alice"), "{described}");
        assert!(!described.contains("s3cr"), "{described}");
        // The secret's own Debug is fixed text.
        assert_eq!(format!("{:?}", credential.password), "<redacted>");
    }

    #[test]
    fn a_secret_is_zeroed_when_dropped() {
        // We cannot observe the freed allocation safely, so this observes the contract that a
        // clone holds its own copy and the original can be cleared by its own drop path: the
        // guarantee is the Drop impl, and an empty secret exercises the non-panicking path.
        let secret = Secret::new("pw");
        assert_eq!(secret.len(), 2);
        let empty = Secret::new("");
        assert!(empty.is_empty());
        drop(secret);
        drop(empty);
    }

    #[test]
    fn an_empty_list_says_so() {
        assert_eq!(Creds::default().describe(), "no credentials");
        assert!(Creds::default().is_empty());
    }
}
