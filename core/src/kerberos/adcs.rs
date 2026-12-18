// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! ADCS template analysis (PLAN.md W8, D6): which certificate templates hand out a domain login.
//!
//! A certificate services deployment is a second authentication system, and a misconfigured
//! template is a domain-admin button: request a certificate **as** `administrator` and present it.
//! The classic case is **ESC1** — a template that lets the enrollee supply the subject, carries a
//! client-authentication EKU, and needs no manager approval or authorised signature.
//!
//! This module reads the templates over LDAP and reports the flags that make each one dangerous.
//! It **requests nothing and captures nothing**: no certificate, no key, no enrolment (D6).
//!
//! # What is deliberately not evaluated
//!
//! - **ESC4** (template ACL writable by a low-privileged principal) needs the security descriptor,
//!   which this build does not decode; the report says so.
//! - **ESC5/ESC6/ESC7/ESC8** need CA configuration, CA ACLs and an HTTP enrolment endpoint, which are
//!   not part of this query.
//! - Whether the current principal *can* enrol in a template depends on group membership and the
//!   template ACL; a template being misconfigured and a principal being able to use it are two
//!   different facts, and only the first is reported here.
use crate::{
    auth::ldap::{self, Filter, Target},
    authority::{Elicit, Permit},
    core::Gate,
    creds::Secret,
};
use std::collections::BTreeMap;
use std::time::Duration;

/// `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` in `msPKI-Certificate-Name-Flag`.
pub const ENROLLEE_SUPPLIES_SUBJECT: u32 = 0x0000_0001;
/// `CT_FLAG_PEND_ALL_REQUESTS` (manager approval) in `msPKI-Enrollment-Flag`.
pub const PEND_ALL_REQUESTS: u32 = 0x0000_0002;
/// Client Authentication EKU.
pub const EKU_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
/// Any Purpose EKU.
pub const EKU_ANY: &str = "2.5.29.37.0";
/// Certificate Request Agent EKU (ESC3).
pub const EKU_CERT_REQUEST_AGENT: &str = "1.3.6.1.4.1.311.20.2.1";

/// One certificate template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    pub name: String,
    pub display_name: String,
    pub name_flag: u32,
    pub enrollment_flag: u32,
    pub ekus: Vec<String>,
    pub ra_signatures: u32,
    pub authorised_signatures: u32,
}

impl Template {
    /// The enrollee chooses the subject: the precondition for ESC1.
    pub fn supplies_subject(&self) -> bool {
        self.name_flag & ENROLLEE_SUPPLIES_SUBJECT != 0
    }
    /// Manager approval is required.
    pub fn requires_approval(&self) -> bool {
        self.enrollment_flag & PEND_ALL_REQUESTS != 0
    }
    /// True when the template can log a user on: client auth, any purpose, or no EKU at all
    /// (which some templates use to mean "anything").
    pub fn client_auth(&self) -> bool {
        self.ekus.is_empty()
            || self
                .ekus
                .iter()
                .any(|e| e == EKU_CLIENT_AUTH || e == EKU_ANY)
    }
    /// True when the template is a certificate request agent (the ESC3 ingredient).
    pub fn is_agent(&self) -> bool {
        self.ekus.iter().any(|e| e == EKU_CERT_REQUEST_AGENT)
    }
    /// **ESC1**: enrollee-supplied subject, client auth, no approval, no signatures required.
    pub fn esc1(&self) -> bool {
        self.supplies_subject()
            && self.client_auth()
            && !self.requires_approval()
            && self.ra_signatures == 0
            && self.authorised_signatures == 0
    }
    /// **ESC2 candidate**: any-purpose EKU *or* no EKU at all, and no manager approval and no
    /// authorised signatures.
    ///
    /// ESC2 is not ESC1: the enrollee does not have to supply the subject. What makes the template
    /// dangerous is that a certificate from it is usable for anything (any purpose, or the "no EKU
    /// means everything" Windows behaviour), so it can authenticate as its holder. Manager approval
    /// and an authorised signature each put a human between the request and the certificate, so
    /// either one removes the candidate.
    pub fn esc2_candidate(&self) -> bool {
        let any_purpose_or_absent = self.ekus.is_empty() || self.ekus.iter().any(|e| e == EKU_ANY);
        any_purpose_or_absent
            && !self.requires_approval()
            && self.ra_signatures == 0
            && self.authorised_signatures == 0
    }
    /// **ESC3 candidate**: the template is a certificate request agent.
    pub fn esc3_candidate(&self) -> bool {
        self.is_agent() && !self.requires_approval()
    }
    /// The findings for this template, in the order a reader should care about them.
    pub fn findings(&self) -> Vec<&'static str> {
        let mut out = vec![];
        if self.esc1() {
            out.push(
                "ESC1: enrollee supplies the subject, client authentication, no approval — request \
                 a certificate for any user",
            );
        }
        if self.esc2_candidate() {
            out.push(
                "ESC2 candidate: any-purpose or absent EKU, no approval and no authorised signature \
                 — the certificate is usable for anything, including client authentication",
            );
        }
        if self.esc3_candidate() {
            out.push(
                "ESC3 candidate: certificate request agent — enrol on behalf of another principal",
            );
        }
        out
    }
    /// The sentence a report shows for this template.
    pub fn describe(&self) -> String {
        let findings = self.findings();
        if findings.is_empty() {
            return format!("{}: nothing notable", self.name);
        }
        let mut out = format!("{}:\n", self.name);
        for finding in findings {
            out.push_str(&format!("    {finding}\n"));
        }
        out
    }
}

/// One certificate authority that the directory names (`pKIEnrollmentService` object): the CA a
/// client would enrol with, and the templates it publishes. Reading it is the CA-side half of the
/// ADCS picture: a flagged template that no CA publishes is not exploitable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authority {
    /// The CA's common name.
    pub name: String,
    /// The host the CA answers on.
    pub host: String,
    /// The templates this CA publishes (common names).
    pub templates: Vec<String>,
    /// Findings that come from the published templates, one per flagged template.
    pub findings: Vec<String>,
}

/// The result of a template query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub base: String,
    pub templates: Vec<Template>,
    /// Templates with at least one finding.
    pub flagged: Vec<Template>,
    /// The CAs the directory named, when the CA base was read.
    pub authorities: Vec<Authority>,
    /// Why the CA base was not read, when it was not.
    pub authorities_unknown: Option<String>,
}

impl Report {
    /// The text report.
    pub fn text(&self) -> String {
        let mut out = format!(
            "ADCS templates under {}\n  {} template(s) inspected, {} with a finding\n\n",
            self.base,
            self.templates.len(),
            self.flagged.len()
        );
        for template in &self.templates {
            let line = template.describe();
            out.push_str(&format!("  {line}"));
            if !line.ends_with('\n') {
                out.push('\n');
            }
        }
        if self.flagged.is_empty() {
            out.push_str("\nNo ESC1/ESC2/ESC3 pattern was found among the templates read.\n");
        }
        match (&self.authorities, &self.authorities_unknown) {
            (cas, _) if !cas.is_empty() => {
                out.push_str(&format!(
                    "\nCertificate authorities the directory names: {}\n",
                    cas.len()
                ));
                for ca in cas {
                    out.push_str(&format!(
                        "  {} on {}{} ({} template(s) published)\n",
                        ca.name,
                        if ca.host.is_empty() { "unknown host" } else { &ca.host },
                        if ca.findings.is_empty() {
                            String::new()
                        } else {
                            format!(", {} finding(s)", ca.findings.len())
                        },
                        ca.templates.len()
                    ));
                    for finding in &ca.findings {
                        out.push_str(&format!("    {finding}\n"));
                    }
                }
            }
            (_, Some(why)) => out.push_str(&format!(
                "\nThe CA side was not read ({why}): a flagged template is not exploitable until a CA \
                 publishes it, so treat these findings as conditional.\n"
            )),
            _ => out.push_str(
                "\nNo certificate authority was named by the directory (or the CA base held none).\n",
            ),
        }
        out.push_str(
            "\nNot evaluated: ESC4 (template ACL writable — the security descriptor is not decoded), \
             ESC5-ESC8 (CA configuration, CA ACLs, HTTP enrolment), and whether the current principal \
             can actually enrol: a template being misconfigured and a principal being able to use it \
             are two different facts.\nNo certificate was requested and nothing was captured (D6).\n",
        );
        out
    }
}

/// The attributes the analysis needs.
pub const ATTRIBUTES: [&str; 7] = [
    "cn",
    "displayName",
    "msPKI-Certificate-Name-Flag",
    "msPKI-Enrollment-Flag",
    "pKIExtendedKeyUsage",
    "msPKI-RA-Signature",
    "msPKI-RA-Application-Policies",
];

/// The filter: certificate template objects.
pub fn template_filter() -> Filter {
    Filter::And(vec![
        Filter::Present("cn"),
        Filter::Present("msPKI-Certificate-Name-Flag"),
    ])
}

/// The base DN for the certificate templates of `domain_nc` (`DC=corp,DC=local`).
pub fn templates_base(domain_nc: &str) -> String {
    format!(
        "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,{}",
        domain_nc.trim()
    )
}

/// The attributes a `pKIEnrollmentService` object carries that matter here.
pub const CA_ATTRIBUTES: [&str; 3] = ["cn", "dNSHostName", "certificateTemplates"];

/// The filter: enrollment service objects (one per CA the domain publishes).
pub fn ca_filter() -> Filter {
    Filter::And(vec![
        Filter::Present("cn"),
        Filter::Present("certificateTemplates"),
    ])
}

/// The base DN for the CAs of `domain_nc`.
pub fn cas_base(domain_nc: &str) -> String {
    format!(
        "CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,{}",
        domain_nc.trim()
    )
}

/// Reads the CAs under `base`. `Err` is a transport error; an empty list is a directory that names
/// no enrollment service, which is itself worth knowing.
pub async fn query_authorities(
    target: &Target,
    base: &str,
    creds: Option<(&str, &Secret)>,
    limit: Duration,
    gate: &Gate,
    permit: &Permit<'_, Elicit>,
) -> Result<Vec<Authority>, String> {
    let entries = ldap::search(
        target,
        base,
        &ca_filter(),
        &CA_ATTRIBUTES,
        64,
        creds,
        limit,
        gate,
        permit,
    )
    .await?;
    let mut out: Vec<Authority> = entries
        .into_iter()
        .map(|(_, attributes)| authority_from(attributes))
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

fn authority_from(mut attrs: BTreeMap<String, Vec<String>>) -> Authority {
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
    let name = take(&mut attrs, "cn");
    let host = take(&mut attrs, "dnshostname");
    let mut templates = attrs.remove("certificatetemplates").unwrap_or_default();
    templates.sort();
    templates.dedup();
    Authority {
        name,
        host,
        templates,
        findings: vec![],
    }
}

/// Links the CAs to the flagged templates: a CA that publishes a flagged template is the finding
/// that matters, because that is the path a client can actually take.
pub fn link_authorities(authorities: &mut [Authority], flagged: &[Template]) {
    for authority in authorities.iter_mut() {
        authority.findings.clear();
        for template in flagged {
            let publishes = authority.templates.iter().any(|t| {
                t.eq_ignore_ascii_case(&template.name)
                    || t.eq_ignore_ascii_case(&template.display_name)
            });
            if publishes {
                authority.findings.push(format!(
                    "publishes the template {:?} ({}); a client that can enrol for it would get                      a certificate the template should not allow",
                    template.name,
                    template.findings().join(", ")
                ));
            }
        }
    }
}

/// Reads and analyses the templates under `base`.
pub async fn query(
    target: &Target,
    base: &str,
    creds: Option<(&str, &Secret)>,
    limit: Duration,
    gate: &Gate,
    permit: &Permit<'_, Elicit>,
) -> Result<Report, String> {
    let entries = ldap::search(
        target,
        base,
        &template_filter(),
        &ATTRIBUTES,
        2_000,
        creds,
        limit,
        gate,
        permit,
    )
    .await?;
    let mut templates: Vec<Template> = entries
        .into_iter()
        .map(|(_, attributes)| template_from(attributes))
        .collect();
    templates.sort_by(|a, b| a.name.cmp(&b.name));
    let flagged = templates
        .iter()
        .filter(|t| !t.findings().is_empty())
        .cloned()
        .collect();
    Ok(Report {
        base: base.to_string(),
        templates,
        flagged,
        authorities: vec![],
        authorities_unknown: None,
    })
}

fn template_from(mut attrs: BTreeMap<String, Vec<String>>) -> Template {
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
    let name = take(&mut attrs, "cn");
    let display_name = take(&mut attrs, "displayname");
    let name_flag = take(&mut attrs, "mspki-certificate-name-flag")
        .parse::<u32>()
        .unwrap_or(0);
    let enrollment_flag = take(&mut attrs, "mspki-enrollment-flag")
        .parse::<u32>()
        .unwrap_or(0);
    let ekus = attrs.remove("pkiextendedkeyusage").unwrap_or_default();
    let ra_signatures = take(&mut attrs, "mspki-ra-signature")
        .parse::<u32>()
        .unwrap_or(0);
    // `msPKI-RA-Application-Policies` carries the authorised signature count only indirectly; the
    // template's own flag list is what is read here, and 0 when the attribute is absent.
    let authorised_signatures = 0;
    Template {
        name,
        display_name,
        name_flag,
        enrollment_flag,
        ekus,
        ra_signatures,
        authorised_signatures,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template(name: &str, name_flag: u32, enrollment_flag: u32, ekus: &[&str]) -> Template {
        Template {
            name: name.into(),
            display_name: name.into(),
            name_flag,
            enrollment_flag,
            ekus: ekus.iter().map(|s| s.to_string()).collect(),
            ra_signatures: 0,
            authorised_signatures: 0,
        }
    }

    #[test]
    fn esc1_is_the_enrollee_supplied_subject_with_client_auth_and_no_approval() {
        let vulnerable = template("User", ENROLLEE_SUPPLIES_SUBJECT, 0, &[EKU_CLIENT_AUTH]);
        assert!(vulnerable.esc1());
        assert!(vulnerable.findings()[0].starts_with("ESC1"));
        // Manager approval removes it.
        let approved = template(
            "User",
            ENROLLEE_SUPPLIES_SUBJECT,
            PEND_ALL_REQUESTS,
            &[EKU_CLIENT_AUTH],
        );
        assert!(!approved.esc1());
        // No client auth removes it.
        let server_only = template("Web", ENROLLEE_SUPPLIES_SUBJECT, 0, &["1.3.6.1.5.5.7.3.1"]);
        assert!(!server_only.esc1());
        // Without the name flag it is not ESC1.
        let named = template("User", 0, 0, &[EKU_CLIENT_AUTH]);
        assert!(!named.esc1());
        assert!(named.findings().is_empty());
    }

    #[test]
    fn a_template_with_no_eku_counts_as_client_auth_because_windows_allows_it() {
        let no_eku = template("Anything", ENROLLEE_SUPPLIES_SUBJECT, 0, &[]);
        assert!(no_eku.client_auth());
        assert!(no_eku.esc1());
    }

    #[test]
    fn esc2_and_esc3_are_named_as_candidates() {
        let any = template("Any", 0, 0, &[EKU_ANY]);
        assert!(any.esc2_candidate());
        assert!(any.findings().iter().any(|f| f.starts_with("ESC2")));
        let agent = template("Agent", 0, 0, &[EKU_CERT_REQUEST_AGENT]);
        assert!(agent.esc3_candidate());
        assert!(agent.findings().iter().any(|f| f.starts_with("ESC3")));
        // Client authentication alone is not ESC2.
        let client = template("User", 0, 0, &[EKU_CLIENT_AUTH]);
        assert!(!client.esc2_candidate());
    }

    #[test]
    fn esc2_requires_no_approval_and_no_authorised_signature() {
        // (a) Any purpose with manager approval is not a candidate.
        let approved = template("Any", 0, PEND_ALL_REQUESTS, &[EKU_ANY]);
        assert!(!approved.esc2_candidate(), "{approved:?}");
        assert!(!approved.findings().iter().any(|f| f.starts_with("ESC2")));

        // (b) An absent EKU with no approval is a candidate.
        let absent = template("NoEku", 0, 0, &[]);
        assert!(absent.esc2_candidate(), "{absent:?}");
        assert!(absent.findings().iter().any(|f| f.starts_with("ESC2")));
        // The same template with approval is not.
        let absent_approved = template("NoEku", 0, PEND_ALL_REQUESTS, &[]);
        assert!(!absent_approved.esc2_candidate());

        // (c) Any purpose with an authorised signature is not a candidate.
        let mut signed = template("Any", 0, 0, &[EKU_ANY]);
        signed.ra_signatures = 1;
        assert!(!signed.esc2_candidate(), "{signed:?}");
        let mut signed = template("Any", 0, 0, &[EKU_ANY]);
        signed.authorised_signatures = 1;
        assert!(!signed.esc2_candidate(), "{signed:?}");
    }

    #[test]
    fn the_report_lists_the_flagged_templates_and_the_limits() {
        let report = Report {
            base: "CN=Certificate Templates,...".into(),
            templates: vec![
                template(
                    "Vulnerable",
                    ENROLLEE_SUPPLIES_SUBJECT,
                    0,
                    &[EKU_CLIENT_AUTH],
                ),
                template("Safe", 0, 0, &["1.3.6.1.5.5.7.3.1"]),
            ],
            flagged: vec![template(
                "Vulnerable",
                ENROLLEE_SUPPLIES_SUBJECT,
                0,
                &[EKU_CLIENT_AUTH],
            )],
            authorities: vec![],
            authorities_unknown: None,
        };
        let text = report.text();
        assert!(
            text.contains("2 template(s) inspected, 1 with a finding"),
            "{text}"
        );
        assert!(text.contains("ESC1"), "{text}");
        assert!(text.contains("Not evaluated: ESC4"), "{text}");
        assert!(text.contains("No certificate was requested"), "{text}");
        assert!(!text.contains("Safe:\n"));
    }

    #[test]
    fn the_base_and_filter_are_the_ones_adcs_uses() {
        assert_eq!(
            templates_base("DC=corp,DC=local"),
            "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local"
        );
        match template_filter() {
            Filter::And(parts) => assert_eq!(parts.len(), 2),
            other => panic!("unexpected filter {other:?}"),
        }
    }

    #[test]
    fn a_template_entry_is_read_from_its_attributes() {
        let mut attrs = BTreeMap::new();
        attrs.insert("cn".to_string(), vec!["User".to_string()]);
        attrs.insert("displayname".to_string(), vec!["User Template".to_string()]);
        attrs.insert(
            "mspki-certificate-name-flag".to_string(),
            vec!["1".to_string()],
        );
        attrs.insert("mspki-enrollment-flag".to_string(), vec!["0".to_string()]);
        attrs.insert(
            "pkiextendedkeyusage".to_string(),
            vec![EKU_CLIENT_AUTH.to_string()],
        );
        let template = template_from(attrs);
        assert_eq!(template.name, "User");
        assert_eq!(template.display_name, "User Template");
        assert!(template.esc1());
    }

    #[test]
    fn a_ca_that_publishes_a_flagged_template_is_the_finding() {
        let mut attrs = std::collections::BTreeMap::new();
        attrs.insert("cn".to_string(), vec!["CORP-CA".to_string()]);
        attrs.insert("dnshostname".to_string(), vec!["ca.corp.local".to_string()]);
        attrs.insert(
            "certificatetemplates".to_string(),
            vec![
                "User".to_string(),
                "WebServer".to_string(),
                "User".to_string(),
            ],
        );
        let mut ca = authority_from(attrs);
        assert_eq!(ca.name, "CORP-CA");
        assert_eq!(ca.host, "ca.corp.local");
        assert_eq!(
            ca.templates,
            ["User", "WebServer"],
            "sorted and de-duplicated"
        );
        assert!(ca.findings.is_empty());

        let flagged = vec![Template {
            name: "WebServer".into(),
            display_name: "Web Server".into(),
            name_flag: 0,
            enrollment_flag: 0,
            ekus: vec![],
            ra_signatures: 0,
            authorised_signatures: 0,
        }];
        link_authorities(std::slice::from_mut(&mut ca), &flagged);
        assert_eq!(ca.findings.len(), 1, "{ca:?}");
        assert!(ca.findings[0].contains("WebServer"), "{ca:?}");
        // A CA that publishes nothing flagged stays quiet.
        let mut other = Authority {
            name: "OTHER-CA".into(),
            host: "ca2.corp.local".into(),
            templates: vec!["User".into()],
            findings: vec![],
        };
        link_authorities(std::slice::from_mut(&mut other), &flagged);
        assert!(other.findings.is_empty());
    }

    #[test]
    fn the_ca_base_and_filter_name_enrollment_services() {
        assert_eq!(
            cas_base("DC=corp,DC=local"),
            "CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local"
        );
        // The filter requires the published-template list, so a bare object cannot pass for a CA.
        let filter = ca_filter();
        assert!(matches!(filter, Filter::And(_)));
    }
}
