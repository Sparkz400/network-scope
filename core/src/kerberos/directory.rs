// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The directory side of roasting (PLAN.md W8, D6): which accounts the directory itself marks.
//!
//! An AS-REQ tells you one account at a time whether pre-authentication is off. The directory tells
//! you the whole set at once, and the second kind of roast with it — **Kerberoastable** accounts,
//! which have a `servicePrincipalName` and therefore a service ticket an attacker can request and
//! crack offline.
//!
//! This module reads the directory (an LDAP search, usually anonymous) and **captures nothing**: no
//! ticket, no hash, no password. It reports the accounts and the flags that make them interesting,
//! which is the D6 default — detection without capture.
//!
//! # The flags that matter
//!
//! - `userAccountControl & 0x400000` (`DONT_REQ_PREAUTH`) — an AS-REP can be obtained without
//!   pre-authentication: AS-REP roastable.
//! - a non-empty `servicePrincipalName` — a service ticket can be requested by any authenticated
//!   user: Kerberoastable.
//! - `userAccountControl & 0x2` (disabled) — listed, but a disabled account is not usable as is.
use crate::{
    auth::ldap::{self, Target},
    authority::{Elicit, Permit},
    core::Gate,
    creds::Secret,
};
use std::{collections::BTreeMap, time::Duration};

/// One account the directory returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub dn: String,
    pub sam: String,
    pub spns: Vec<String>,
    pub uac: u32,
}

impl Account {
    /// True when the account is disabled (`ACCOUNTDISABLE`).
    pub fn disabled(&self) -> bool {
        self.uac & 0x0000_0002 != 0
    }
    /// True when pre-authentication is not required: AS-REP roastable.
    pub fn asrep_roastable(&self) -> bool {
        self.uac & 0x0040_0000 != 0
    }
    /// True when the account has a service principal name: Kerberoastable.
    pub fn kerberoastable(&self) -> bool {
        !self.spns.is_empty()
    }
    /// The sentence a report shows for this account.
    pub fn describe(&self) -> String {
        let mut flags = vec![];
        if self.asrep_roastable() {
            flags.push("AS-REP roastable (pre-authentication off)");
        }
        if self.kerberoastable() {
            flags.push("Kerberoastable (service principal name)");
        }
        if self.disabled() {
            flags.push("disabled");
        }
        if flags.is_empty() {
            return format!("{}: nothing notable", self.sam);
        }
        format!("{}: {}", self.sam, flags.join("; "))
    }
}

/// The roastable set, split by kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roast {
    pub base: String,
    pub accounts: Vec<Account>,
}

impl Roast {
    /// Accounts whose pre-authentication is off.
    pub fn asrep(&self) -> Vec<&Account> {
        self.accounts
            .iter()
            .filter(|a| a.asrep_roastable() && !a.disabled())
            .collect()
    }
    /// Accounts with a service principal name.
    pub fn kerberoast(&self) -> Vec<&Account> {
        self.accounts
            .iter()
            .filter(|a| a.kerberoastable() && !a.disabled())
            .collect()
    }
    /// The text report.
    pub fn text(&self) -> String {
        let asrep = self.asrep();
        let kerb = self.kerberoast();
        let mut out = format!(
            "Directory roast report for {} ({} account(s) inspected)\n\n",
            self.base,
            self.accounts.len()
        );
        if asrep.is_empty() {
            out.push_str("AS-REP roastable: none\n");
        } else {
            out.push_str(&format!("AS-REP roastable: {}\n", asrep.len()));
            for account in asrep {
                out.push_str(&format!("  {}\n", account.describe()));
            }
        }
        if kerb.is_empty() {
            out.push_str("\nKerberoastable: none\n");
        } else {
            out.push_str(&format!("\nKerberoastable: {}\n", kerb.len()));
            for account in kerb {
                out.push_str(&format!(
                    "  {} ({})\n",
                    account.sam,
                    account.spns.join(", ")
                ));
            }
        }
        out.push_str(
            "\nNo ticket and no hash was captured (D6): this lists the accounts the directory marks, \
             not their secrets. Fix: require pre-authentication on AS-REP-roastable accounts, replace \
             user service accounts with managed service accounts, and rotate the passwords of the rest.\n",
        );
        out
    }
}

/// Analyses the accounts a search returned.
pub fn analyse(base: &str, accounts: Vec<Account>) -> Roast {
    Roast {
        base: base.to_string(),
        accounts,
    }
}

/// The filter to ask for: user objects with the attributes that matter.
pub fn user_filter() -> ldap::Filter {
    ldap::Filter::And(vec![
        ldap::Filter::Present("objectClass"),
        ldap::Filter::Present("sAMAccountName"),
    ])
}

/// The attributes the analysis needs.
pub const ATTRIBUTES: [&str; 4] = [
    "sAMAccountName",
    "servicePrincipalName",
    "userAccountControl",
    "distinguishedName",
];

/// Runs the search: bind (anonymously unless credentials are given), then the user query.
///
/// The permit is the authority and must be `Elicit`: a directory search is a guess that the server
/// answers, and it is logged as an `auth-bind` with the base DN.
pub async fn query(
    target: &Target,
    base: &str,
    creds: Option<(&str, &Secret)>,
    limit: Duration,
    gate: &Gate,
    permit: &Permit<'_, Elicit>,
) -> Result<Vec<Account>, String> {
    let entries = ldap::search(
        target,
        base,
        &user_filter(),
        &ATTRIBUTES,
        2_000,
        creds,
        limit,
        gate,
        permit,
    )
    .await?;
    Ok(entries
        .into_iter()
        .map(|(dn, attributes)| account_from(dn, attributes))
        .collect())
}

fn account_from(dn: String, mut attrs: BTreeMap<String, Vec<String>>) -> Account {
    let take = |attrs: &mut BTreeMap<String, Vec<String>>, name: &str| {
        attrs
            .remove(&name.to_ascii_lowercase())
            .and_then(|mut v| {
                if v.is_empty() {
                    None
                } else {
                    Some(v.remove(0))
                }
            })
            .unwrap_or_default()
    };
    let sam = take(&mut attrs, "samaccountname");
    let uac = take(&mut attrs, "useraccountcontrol")
        .parse::<u32>()
        .unwrap_or(0);
    let spns = attrs
        .remove("serviceprincipalname")
        .unwrap_or_default()
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    let dn = if dn.is_empty() {
        take(&mut attrs, "distinguishedname")
    } else {
        dn
    };
    Account { dn, sam, spns, uac }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(sam: &str, spns: &[&str], uac: u32) -> Account {
        Account {
            dn: format!("CN={sam},DC=corp"),
            sam: sam.into(),
            spns: spns.iter().map(|s| s.to_string()).collect(),
            uac,
        }
    }

    #[test]
    fn the_uac_bits_are_read_the_way_windows_sets_them() {
        // 0x400000 = DONT_REQ_PREAUTH, 0x2 = ACCOUNTDISABLE.
        let roastable = account("alice", &[], 0x400000);
        assert!(roastable.asrep_roastable());
        assert!(!roastable.kerberoastable());
        let service = account("svc_sql", &["MSSQLSvc/db:1433"], 0x200);
        assert!(service.kerberoastable());
        assert!(!service.asrep_roastable());
        let disabled = account("old", &[], 0x400000 | 0x2);
        assert!(disabled.disabled());
        assert!(disabled.describe().contains("disabled"));
    }

    #[test]
    fn the_roast_report_splits_the_two_kinds_and_excludes_disabled_accounts() {
        let roast = analyse(
            "DC=corp,DC=local",
            vec![
                account("alice", &[], 0x400000),
                account("svc_sql", &["MSSQLSvc/db:1433"], 0x200),
                account("stale", &["HTTP/old"], 0x400000 | 0x2),
                account("bob", &[], 0x200),
            ],
        );
        assert_eq!(roast.asrep().len(), 1);
        assert_eq!(roast.asrep()[0].sam, "alice");
        assert_eq!(roast.kerberoast().len(), 1);
        assert_eq!(roast.kerberoast()[0].sam, "svc_sql");
        let text = roast.text();
        assert!(text.contains("AS-REP roastable: 1"), "{text}");
        assert!(text.contains("Kerberoastable: 1"), "{text}");
        assert!(
            text.contains("No ticket and no hash was captured"),
            "{text}"
        );
        // A disabled account with both flags is listed by neither.
        assert!(!text.contains("stale"));
    }

    /// One LDAPMessage: SEQUENCE { INTEGER id, <op> }.
    fn message(id: u8, op: Vec<u8>) -> Vec<u8> {
        let mut content = vec![0x02, 0x01, id];
        content.extend(op);
        let mut out = vec![0x30];
        assert!(content.len() < 0x80, "the test messages are short");
        out.push(content.len() as u8);
        out.extend(content);
        out
    }

    fn bind_response() -> Vec<u8> {
        // [APPLICATION 1] { ENUMERATED 0, "", "" }
        message(
            1,
            vec![0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00],
        )
    }

    fn search_entry(sam: &str, uac: u32, spns: &[&str]) -> Vec<u8> {
        let attribute = |kind: &str, values: &[String]| {
            let mut set = vec![];
            for value in values {
                set.push(0x04);
                set.push(value.len() as u8);
                set.extend(value.as_bytes());
            }
            let mut inner = vec![0x04, kind.len() as u8];
            inner.extend(kind.as_bytes());
            inner.push(0x31);
            inner.push(set.len() as u8);
            inner.extend(set);
            let mut out = vec![0x30, inner.len() as u8];
            out.extend(inner);
            out
        };
        let mut attrs = vec![];
        attrs.extend(attribute("sAMAccountName", &[sam.to_string()]));
        attrs.extend(attribute("userAccountControl", &[uac.to_string()]));
        if !spns.is_empty() {
            attrs.extend(attribute(
                "servicePrincipalName",
                &spns.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
            ));
        }
        let mut body = vec![0x04, sam.len() as u8];
        body.extend(sam.as_bytes());
        body.push(0x30);
        body.push(attrs.len() as u8);
        body.extend(attrs);
        let mut op = vec![0x64, body.len() as u8];
        op.extend(body);
        message(2, op)
    }

    fn search_done() -> Vec<u8> {
        message(
            2,
            vec![0x65, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00],
        )
    }

    #[tokio::test]
    async fn a_mock_directory_returns_its_roastable_accounts() {
        use crate::authority::{Cx, Lease};
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else {
                return;
            };
            let mut buffer = [0u8; 4096];
            // The bind request, then its answer.
            let _ = socket.read(&mut buffer);
            let _ = socket.write_all(&bind_response());
            // The search request, then one entry and the done message.
            let _ = socket.read(&mut buffer);
            let mut reply = search_entry("alice", 0x40_0000, &[]);
            reply.extend(search_entry("svc_sql", 0x200, &["MSSQLSvc/db:1433"]));
            reply.extend(search_done());
            let _ = socket.write_all(&reply);
            let _ = socket.flush();
        });
        let target = ldap::Target {
            host: "127.0.0.1".into(),
            port: addr.port(),
        };
        let gate = Gate::unlimited();
        let mut cx = Cx::new(
            &gate,
            Lease::unbounded(&crate::policy::Policy::default().resolve()),
        );
        let permit = cx
            .authorize::<Elicit>(crate::policy::Technique::LdapBind)
            .unwrap();
        let accounts = query(
            &target,
            "DC=corp,DC=local",
            None,
            Duration::from_secs(5),
            &gate,
            &permit,
        )
        .await
        .unwrap();
        assert_eq!(accounts.len(), 2, "{accounts:?}");
        assert_eq!(accounts[0].sam, "alice");
        assert!(accounts[0].asrep_roastable());
        assert_eq!(accounts[1].sam, "svc_sql");
        assert!(accounts[1].kerberoastable());
        let roast = analyse("DC=corp,DC=local", accounts);
        assert_eq!(roast.asrep().len(), 1);
        assert_eq!(roast.kerberoast().len(), 1);
    }

    #[test]
    fn an_empty_directory_says_both_lists_are_empty() {
        let roast = analyse("DC=corp", vec![]);
        assert!(roast.text().contains("AS-REP roastable: none"));
        assert!(roast.text().contains("Kerberoastable: none"));
    }

    #[test]
    fn the_search_filter_asks_for_users() {
        let filter = user_filter();
        match filter {
            ldap::Filter::And(parts) => {
                assert_eq!(parts.len(), 2);
                assert_eq!(parts[0], ldap::Filter::Present("objectClass"));
            }
            other => panic!("unexpected filter {other:?}"),
        }
    }

    #[test]
    fn a_split_message_is_reassembled_and_an_unknown_stream_is_dropped() {
        // A minimal SEQUENCE of 3 content bytes: 0x30 0x03 0x02 0x01 0x01.
        let mut buffer = vec![0x30, 0x03, 0x02, 0x01];
        assert!(ldap::split_message(&mut buffer).is_none(), "incomplete");
        buffer.push(0x01);
        assert_eq!(
            ldap::split_message(&mut buffer),
            Some(vec![0x30, 0x03, 0x02, 0x01, 0x01])
        );
        assert!(buffer.is_empty());
        // A stream that does not start with a SEQUENCE drops a byte rather than spinning.
        let mut junk = vec![0x99, 0x00];
        assert!(ldap::split_message(&mut junk).is_none());
        assert_eq!(junk, vec![0x00]);
    }
}
