// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `kerberos asrep` (PLAN.md W8, D6): which principals does the KDC answer without pre-authentication?
//!
//! One AS-REQ per candidate principal, no `PA-DATA`, and a verdict read from the answer. The
//! encrypted part of an AS-REP is never read, stored or printed: this command **detects** roastable
//! accounts and captures nothing. `--capture-hashes` (D6) is a separate, vault-only path that does
//! not exist yet.
use crate::{
    auth,
    authority::{self, Elicit},
    kerberos::{self, Verdict},
    policy::{self, Hazard},
    ui::{
        Ctx,
        args::{number, policy_from_options},
        guard, output,
    },
};

pub(super) fn run(ctx: &mut Ctx) -> Result<(), String> {
    match ctx.pos.first().map(String::as_str) {
        Some("asrep") => asrep(ctx),
        Some("directory") => directory(ctx),
        Some("adcs") => adcs(ctx),
        Some(other) => Err(format!(
            "Unknown kerberos action {other}; use asrep, directory or adcs"
        )),
        None => Err("kerberos needs an action: asrep, directory or adcs".into()),
    }
}

fn asrep(ctx: &mut Ctx) -> Result<(), String> {
    let kdc = parse_kdc(
        ctx.opts
            .get("kdc")
            .map(String::as_str)
            .ok_or("kerberos asrep needs --kdc HOST[:88]")?,
    )?;
    let realm = ctx
        .opts
        .get("realm")
        .cloned()
        .ok_or("kerberos asrep needs --realm CORP.LOCAL")?;
    if !realm
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(format!("--realm {realm} is not a realm name"));
    }
    let principals = load_principals(ctx)?;
    if principals.is_empty() {
        return Err("no principals to ask about; give --users a,b or --user-file FILE".into());
    }
    if principals.len() > 500 {
        return Err(format!(
            "{} principals is more than this command asks about in one run (limit 500)",
            principals.len()
        ));
    }
    let effective = policy_from_options(&ctx.opts)?.resolve();
    if let Err(denial) = effective.allows(policy::Technique::KerberosAs) {
        return Err(denial.explain(policy::Technique::KerberosAs, effective.ceiling));
    }
    // An AS-REQ is traffic to the KDC: check the host against the scope before any request. The
    // guard runs before the vault work so a refusal leaves nothing behind either.
    if !guard::enforce_hosts(ctx, &[kdc.ip().to_string()])? {
        return Ok(());
    }
    // D6: capture is opt-in, and a capture without an encrypted destination is refused up front.
    let capture = ctx.opts.contains_key("capture-hashes");
    let vault = match (capture, ctx.opts.get("vault")) {
        (true, None) => {
            return Err(
                "--capture-hashes needs --vault: a captured blob must be sealed into an encrypted \
                 container. Printing it or writing it to a plain file is a leak"
                    .into(),
            );
        }
        (true, Some(path)) => {
            let passphrase = std::env::var("NETWORK_SCOPE_VAULT_PASSPHRASE").map_err(|_| {
                "The vault passphrase must be in NETWORK_SCOPE_VAULT_PASSPHRASE (never on the \
                 command line)"
                    .to_string()
            })?;
            if passphrase.is_empty() {
                return Err("NETWORK_SCOPE_VAULT_PASSPHRASE is empty".into());
            }
            let engagement = ctx
                .opts
                .get("engagement")
                .cloned()
                .unwrap_or_else(|| "engagement".to_string());
            Some((std::path::PathBuf::from(path), passphrase, engagement))
        }
        (false, Some(_)) => {
            return Err(
                "--vault only has an effect with --capture-hashes; this command detects and \
                 captures nothing by default"
                    .into(),
            );
        }
        (false, None) => None,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the runtime could not start: {e}"))?;
    let gate = crate::ui::args::gate_from_options(&ctx.opts)?;
    let sent = gate.log().clone();
    let limit = std::time::Duration::from_millis(
        number(&ctx.opts, "timeout", 3_000u64)?.clamp(100, 30_000),
    );
    let mut lines = vec![format!(
        "Kerberos AS-REQ against {} realm {} (hazard {}, no pre-authentication sent)\n",
        kdc,
        realm.to_uppercase(),
        Hazard::Elicit.id()
    )];
    let mut roastable = vec![];
    let mut captured: Vec<kerberos::Capture> = vec![];
    let mut existing = 0;
    let mut unknown = 0;
    let mut inconclusive = 0;
    for principal in &principals {
        let mut cx = authority::Cx::new(&gate, authority::Lease::unbounded(&effective));
        let permit = cx
            .authorize::<Elicit>(policy::Technique::KerberosAs)
            .map_err(|d| d.explain())?;
        let (verdict, blob) = runtime.block_on(kerberos::asreq::exchange_asreq_capture(
            kdc, &realm, principal, limit, &gate, &permit, capture,
        ));
        if let Some(blob) = blob {
            captured.push(kerberos::Capture {
                principal: principal.clone(),
                realm: realm.to_uppercase(),
                blob,
            });
        }
        if verdict.is_roastable() {
            roastable.push(principal.clone());
        } else if matches!(verdict, Verdict::PreauthRequired) {
            existing += 1;
        } else if matches!(verdict, Verdict::UnknownPrincipal) {
            unknown += 1;
        } else if !verdict.is_conclusive() {
            inconclusive += 1;
        }
        lines.push(format!("  {principal}: {}", verdict.describe()));
    }
    let capture_report = match (&vault, captured.is_empty()) {
        (Some((path, passphrase, engagement)), false) => {
            let receipt = kerberos::capture::seal(
                &captured,
                path,
                passphrase,
                engagement,
                crate::vault::Tier::T0,
            )
            .map_err(|refusal| refusal.explain())?;
            kerberos::CaptureReport {
                principals: captured.iter().map(|c| c.principal.clone()).collect(),
                path: Some(path.display().to_string()),
                digest: Some(receipt.header.digest),
            }
        }
        _ => kerberos::CaptureReport::default(),
    };
    lines.push(String::new());
    if roastable.is_empty() {
        lines.push("No AS-REP-roastable principal was found among those asked about.".into());
    } else {
        lines.push(format!(
            "AS-REP-roastable (pre-authentication disabled): {}",
            roastable.join(", ")
        ));
    }
    lines.push(format!(
        "{} existing with pre-authentication, {} unknown, {} inconclusive (of {} asked)",
        existing,
        unknown,
        inconclusive,
        principals.len()
    ));
    lines.push(capture_report.text());
    lines.push(
        "Roastable accounts are corrected by requiring pre-authentication, or by rotating the \
         account's password twice."
            .into(),
    );
    if ctx.opts.contains_key("sent-log") {
        lines.push(String::new());
        lines.push(crate::sendlog::format_table(&sent.snapshot()));
    }
    if ctx.opts.get("format").map(String::as_str) == Some("json") {
        let doc = asrep_document(
            kdc,
            &realm,
            principals.len(),
            &roastable,
            existing,
            unknown,
            inconclusive,
            capture_report.count(),
        )?;
        return output(&doc, &ctx.opts);
    }
    output(&lines.join("\n"), &ctx.opts)
}

fn parse_kdc(text: &str) -> Result<std::net::SocketAddr, String> {
    // Accept `host`, `host:port`, and a URL for convenience (`kerberos://` is not a thing, so a bare
    // URL is a mistake worth naming).
    if text.contains("://") {
        return Err(format!(
            "--kdc takes HOST[:PORT], not a URL ({text}); the port defaults to 88"
        ));
    }
    let (host, port) = match text.rsplit_once(':') {
        Some((host, port)) => (
            host.trim_matches(['[', ']']).to_string(),
            port.parse::<u16>()
                .map_err(|_| format!("{text} does not name a port between 1 and 65535"))?,
        ),
        None => (text.to_string(), 88u16),
    };
    if host.is_empty() || port == 0 {
        return Err(format!("{text} is not HOST[:PORT]"));
    }
    let ip: std::net::IpAddr = host.parse().map_err(|_| {
        format!("{host} is not an IP address; name the KDC by address, not by name")
    })?;
    Ok(std::net::SocketAddr::new(ip, port))
}

/// The preflight both directory commands run before an LDAP bind.
///
/// A credentialed bind is a credential guess, so it follows the same D7 rule as `auth-check`: the
/// credential dial must allow `ldap-bind`, the operator must assert `--lockout-threshold` (the
/// preflight refuses an unknown policy with the same message), and a threshold of 1 refuses the
/// attempt outright because a single try can lock the account. An anonymous query sends no
/// credential, so it needs no threshold; it only has to be a technique the selection allows (the
/// credential dial does not apply to it).
fn ldap_preflight(
    ctx: &Ctx,
    credentialed: bool,
    effective: &policy::Effective,
) -> Result<(), String> {
    if credentialed {
        let lockout = auth::lockout_from(
            ctx.opts.get("lockout-threshold").map(String::as_str),
            ctx.opts.get("lockout-window").map(String::as_str),
        )?;
        auth::preflight_credentialed(
            lockout,
            policy::Technique::LdapBind,
            effective,
            // One bind, and the preflight caps it at one below the lockout threshold.
            1,
            auth::SprayOptions {
                per_account: 1,
                total: 1,
            },
        )?;
        return Ok(());
    }
    match effective.allows(policy::Technique::LdapBind) {
        Err(policy::Denial::CredentialsRequired) => Ok(()),
        Err(denial) => Err(denial.explain(policy::Technique::LdapBind, effective.ceiling)),
        Ok(()) => Ok(()),
    }
}

fn load_principals(ctx: &Ctx) -> Result<Vec<String>, String> {
    let mut out = vec![];
    if let Some(list) = ctx.opts.get("users") {
        for name in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            out.push(name.to_string());
        }
    }
    if let Some(path) = ctx.opts.get("user-file") {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        for line in text.lines() {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with('#') {
                out.push(line.to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn directory(ctx: &mut Ctx) -> Result<(), String> {
    let target_text = ctx
        .opts
        .get("ldap")
        .cloned()
        .ok_or("kerberos directory needs --ldap HOST[:389]")?;
    let target = crate::auth::ldap::Target::parse(&target_text)?;
    let base = ctx
        .opts
        .get("base")
        .cloned()
        .ok_or("kerberos directory needs --base, for example dc=corp,dc=local")?;
    if !base.contains('=') {
        return Err(format!(
            "--base {base} is not a distinguished name (expected something like DC=corp,DC=local)"
        ));
    }
    let effective = policy_from_options(&ctx.opts)?.resolve();
    let creds = match ctx.opts.get("user") {
        Some(user) => {
            let name = ctx
                .opts
                .get("password-env")
                .map(String::as_str)
                .unwrap_or("NETWORK_SCOPE_PASSWORD");
            let password = std::env::var(name).map_err(|_| {
                format!("The password must be in the environment variable {name} (never on the command line)")
            })?;
            Some((user.clone(), crate::creds::Secret::new(&password)))
        }
        None => None,
    };
    // A credentialed directory bind is a credential guess: it needs the lockout policy and the
    // credential dial, exactly like `auth-check`. An anonymous query needs neither.
    ldap_preflight(ctx, creds.is_some(), &effective)?;
    // A directory search is traffic to the LDAP server: check the host before sending.
    if !guard::enforce_hosts(ctx, std::slice::from_ref(&target.host))? {
        return Ok(());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the runtime could not start: {e}"))?;
    let gate = crate::ui::args::gate_from_options(&ctx.opts)?;
    let sent = gate.log().clone();
    let limit = std::time::Duration::from_millis(
        number(&ctx.opts, "timeout", 10_000u64)?.clamp(100, 120_000),
    );
    let mut cx = authority::Cx::new(
        &gate,
        authority::Lease::for_explicit(&effective, policy::Technique::LdapBind),
    );
    let permit = cx
        .authorize::<Elicit>(policy::Technique::LdapBind)
        .map_err(|d| d.explain())?;
    let credentials = creds.as_ref().map(|(user, secret)| (user.as_str(), secret));
    let (accounts, truncated) = runtime
        .block_on(kerberos::directory::query(
            &target,
            &base,
            credentials,
            limit,
            &gate,
            &permit,
        ))
        .map_err(|e| format!("the directory search failed: {e}"))?;
    let roast = kerberos::directory::analyse_with_limit(&base, accounts, truncated);
    if ctx.opts.get("format").map(String::as_str) == Some("json") {
        let doc = directory_document(&base, &roast)?;
        return output(&doc, &ctx.opts);
    }
    let mut text = roast.text();
    if ctx.opts.contains_key("sent-log") {
        text.push('\n');
        text.push_str(&crate::sendlog::format_table(&sent.snapshot()));
    }
    output(&text, &ctx.opts)
}

fn adcs(ctx: &mut Ctx) -> Result<(), String> {
    let target_text = ctx
        .opts
        .get("ldap")
        .cloned()
        .ok_or("kerberos adcs needs --ldap HOST[:389]")?;
    let target = crate::auth::ldap::Target::parse(&target_text)?;
    // The base is the domain naming context, or an explicit override for a non-standard layout.
    let base = match (ctx.opts.get("base"), ctx.opts.get("domain")) {
        (Some(base), _) => base.clone(),
        (None, Some(domain)) => {
            let nc: Vec<String> = domain
                .split('.')
                .filter(|part| !part.is_empty())
                .map(|part| format!("DC={part}"))
                .collect();
            if nc.is_empty() {
                return Err(format!("--domain {domain} is not a domain name"));
            }
            kerberos::adcs::templates_base(&nc.join(","))
        }
        (None, None) => {
            return Err(
                "kerberos adcs needs --domain corp.local (or --base with the full template path)"
                    .into(),
            );
        }
    };
    let effective = policy_from_options(&ctx.opts)?.resolve();
    let creds = match ctx.opts.get("user") {
        Some(user) => {
            let name = ctx
                .opts
                .get("password-env")
                .map(String::as_str)
                .unwrap_or("NETWORK_SCOPE_PASSWORD");
            let password = std::env::var(name).map_err(|_| {
                format!("The password must be in the environment variable {name} (never on the command line)")
            })?;
            Some((user.clone(), crate::creds::Secret::new(&password)))
        }
        None => None,
    };
    // The same credentialed-LDAP rule as `kerberos directory`: a bind with a credential needs the
    // lockout policy and the credential dial; an anonymous query needs neither.
    ldap_preflight(ctx, creds.is_some(), &effective)?;
    if !guard::enforce_hosts(ctx, std::slice::from_ref(&target.host))? {
        return Ok(());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the runtime could not start: {e}"))?;
    let gate = crate::ui::args::gate_from_options(&ctx.opts)?;
    let sent = gate.log().clone();
    let limit = std::time::Duration::from_millis(
        number(&ctx.opts, "timeout", 10_000u64)?.clamp(100, 120_000),
    );
    let mut cx = authority::Cx::new(
        &gate,
        authority::Lease::for_explicit(&effective, policy::Technique::LdapBind),
    );
    let permit = cx
        .authorize::<Elicit>(policy::Technique::LdapBind)
        .map_err(|d| d.explain())?;
    let credentials = creds.as_ref().map(|(user, secret)| (user.as_str(), secret));
    let mut report = runtime
        .block_on(kerberos::adcs::query(
            &target,
            &base,
            credentials,
            limit,
            &gate,
            &permit,
        ))
        .map_err(|e| format!("the template search failed: {e}"))?;
    // The CA side: a flagged template is only exploitable when a CA publishes it. The CA base is
    // derived from the same naming context; a directory that cannot be read there leaves the
    // findings conditional, which the report says instead of hiding.
    if let Some(domain) = ctx.opts.get("domain") {
        let nc: Vec<String> = domain
            .split('.')
            .filter(|part| !part.is_empty())
            .map(|part| format!("DC={part}"))
            .collect();
        let cas_base = kerberos::adcs::cas_base(&nc.join(","));
        match runtime.block_on(kerberos::adcs::query_authorities(
            &target,
            &cas_base,
            credentials,
            limit,
            &gate,
            &permit,
        )) {
            Ok(mut authorities) => {
                kerberos::adcs::link_authorities(&mut authorities, &report.flagged);
                report.authorities = authorities;
            }
            Err(e) => report.authorities_unknown = Some(e),
        }
    } else {
        report.authorities_unknown =
            Some("no --domain was given, so the CA base could not be derived".into());
    }
    if ctx.opts.get("format").map(String::as_str) == Some("json") {
        let doc = adcs_document(&report)?;
        return output(&doc, &ctx.opts);
    }
    let mut text = report.text();
    if ctx.opts.contains_key("sent-log") {
        text.push('\n');
        text.push_str(&crate::sendlog::format_table(&sent.snapshot()));
    }
    output(&text, &ctx.opts)
}

/// The `kerberos-asrep` document, so the command and its schema test share one shape.
#[allow(clippy::too_many_arguments)]
fn asrep_document(
    kdc: std::net::SocketAddr,
    realm: &str,
    asked: usize,
    roastable: &[String],
    with_preauth: usize,
    unknown: usize,
    inconclusive: usize,
    captured: usize,
) -> Result<String, String> {
    Ok(format!(
        "{}\n",
        crate::schema::object(
            "kerberos-asrep",
            &serde_json::json!({
                "kdc": kdc.to_string(),
                "realm": realm.to_uppercase(),
                "asked": asked,
                "roastable": roastable,
                "with_preauth": with_preauth,
                "unknown": unknown,
                "inconclusive": inconclusive,
                "captured_hashes": captured,
            })
        )?
    ))
}

/// The `kerberos-directory` document.
fn directory_document(base: &str, roast: &kerberos::Roast) -> Result<String, String> {
    let asrep: Vec<String> = roast.asrep().iter().map(|a| a.sam.clone()).collect();
    let kerberoast: Vec<serde_json::Value> = roast
        .kerberoast()
        .iter()
        .map(|a| serde_json::json!({"account": a.sam, "spns": a.spns}))
        .collect();
    Ok(format!(
        "{}\n",
        crate::schema::object(
            "kerberos-directory",
            &serde_json::json!({
                "base": base,
                "inspected": roast.accounts.len(),
                "asrep_roastable": asrep,
                "kerberoastable": kerberoast,
                "truncated": roast.truncated,
                "captured_hashes": 0,
            })
        )?
    ))
}

/// The `kerberos-adcs` document.
fn adcs_document(report: &kerberos::AdcsReport) -> Result<String, String> {
    let templates: Vec<serde_json::Value> = report
        .templates
        .iter()
        .map(|t| {
            serde_json::json!({
                "name": t.name,
                "display_name": t.display_name,
                "name_flag": t.name_flag,
                "enrollment_flag": t.enrollment_flag,
                "ekus": t.ekus,
                "esc1": t.esc1(),
                "esc2_candidate": t.esc2_candidate(),
                "esc3_candidate": t.esc3_candidate(),
                "findings": t.findings(),
            })
        })
        .collect();
    Ok(format!(
        "{}\n",
        crate::schema::object(
            "kerberos-adcs",
            &serde_json::json!({
                "base": report.base,
                "templates": templates,
                "flagged": report.flagged.len(),
                "authorities": report.authorities.iter().map(|ca| serde_json::json!({
                    "name": ca.name,
                    "host": ca.host,
                    "templates": ca.templates,
                    "findings": ca.findings,
                })).collect::<Vec<_>>(),
                "authorities_unknown": report.authorities_unknown,
                "captured_certificates": 0,
            })
        )?
    ))
}

#[cfg(test)]
mod tests {
    use super::{adcs_document, asrep_document, directory_document};
    use crate::{
        kerberos,
        ui::{ExitCode, run, testutil::args},
    };

    #[test]
    fn the_pieces_are_named_when_missing() {
        assert!(run(&args(&["kerberos"])).unwrap_err().contains("asrep"));
        let err = run(&args(&["kerberos", "asrep"])).unwrap_err();
        assert!(err.contains("--kdc"), "{err}");
        let err = run(&args(&["kerberos", "asrep", "--kdc", "10.0.0.1"])).unwrap_err();
        assert!(err.contains("--realm"), "{err}");
        let err = run(&args(&[
            "kerberos",
            "asrep",
            "--kdc",
            "10.0.0.1",
            "--realm",
            "CORP.LOCAL",
        ]))
        .unwrap_err();
        assert!(err.contains("--users"), "{err}");
    }

    #[test]
    fn a_url_or_name_as_the_kdc_is_refused_with_the_reason() {
        let url = run(&args(&[
            "kerberos",
            "asrep",
            "--kdc",
            "kerberos://dc1",
            "--realm",
            "CORP.LOCAL",
            "--users",
            "a",
        ]))
        .unwrap_err();
        assert!(url.contains("not a URL"), "{url}");
        let name = run(&args(&[
            "kerberos",
            "asrep",
            "--kdc",
            "dc1.corp.local",
            "--realm",
            "CORP.LOCAL",
            "--users",
            "a",
        ]))
        .unwrap_err();
        assert!(name.contains("not an IP address"), "{name}");
    }

    #[test]
    fn a_mock_kdc_with_preauth_disabled_is_reported_as_roastable() {
        // A UDP KDC that answers every AS-REQ with an AS-REP.
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            if let Ok((_, peer)) = socket.recv_from(&mut buffer) {
                // A structurally valid AS-REP: [APPLICATION 11] { SEQUENCE { pvno, msg-type,
                // [6] EncryptedData } }.
                let reply = [
                    0x6b, 0x15, 0x30, 0x13, 0xa0, 0x03, 0x02, 0x01, 0x05, 0xa1, 0x03, 0x02, 0x01,
                    0x0b, 0xa6, 0x07, 0x30, 0x05, 0xa0, 0x03, 0x02, 0x01, 0x12,
                ];
                let _ = socket.send_to(&reply, peer);
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        });
        let dir = std::env::temp_dir().join(format!("ns-krb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("asrep.txt");
        run(&args(&[
            "kerberos",
            "asrep",
            "--kdc",
            &format!("127.0.0.1:{}", addr.port()),
            "--realm",
            "CORP.LOCAL",
            "--users",
            "alice",
            "--scope",
            "127.0.0.0/8",
            "--timeout",
            "1000",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("roastable"), "{text}");
        assert!(text.contains("No hash was captured"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_directory_pieces_are_named_when_missing() {
        let err = run(&args(&["kerberos", "directory"])).unwrap_err();
        assert!(err.contains("--ldap"), "{err}");
        let err = run(&args(&["kerberos", "directory", "--ldap", "127.0.0.1:1"])).unwrap_err();
        assert!(err.contains("--base"), "{err}");
        let err = run(&args(&[
            "kerberos",
            "directory",
            "--ldap",
            "127.0.0.1:1",
            "--base",
            "notadn",
        ]))
        .unwrap_err();
        assert!(err.contains("distinguished name"), "{err}");
    }

    #[test]
    fn a_mock_directory_reports_both_roast_kinds() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else {
                return;
            };
            let mut buffer = [0u8; 4096];
            // Bind answer.
            let _ = socket.read(&mut buffer);
            let _ = socket.write_all(&[
                0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
            ]);
            // Search answer: one AS-REP-roastable entry, then done.
            let _ = socket.read(&mut buffer);
            let mut reply = entry("alice", 0x40_0000, &[]);
            reply.extend(entry("svc_sql", 0x200, &["MSSQLSvc/db:1433"]));
            reply.extend([
                0x30, 0x0c, 0x02, 0x01, 0x02, 0x65, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
            ]);
            let _ = socket.write_all(&reply);
        });
        fn entry(sam: &str, uac: u32, spns: &[&str]) -> Vec<u8> {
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
            let mut message = vec![0x02, 0x01, 0x02];
            message.extend(op);
            let mut out = vec![0x30, message.len() as u8];
            out.extend(message);
            out
        }
        let dir = std::env::temp_dir().join(format!("ns-krbdir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("dir.txt");
        run(&args(&[
            "kerberos",
            "directory",
            "--ldap",
            &format!("127.0.0.1:{}", addr.port()),
            "--base",
            "dc=corp,dc=local",
            "--scope",
            "127.0.0.0/8",
            "--timeout",
            "5000",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("AS-REP roastable: 1"), "{text}");
        assert!(text.contains("Kerberoastable: 1"), "{text}");
        assert!(text.contains("alice"), "{text}");
        assert!(text.contains("svc_sql"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_adcs_pieces_are_named_when_missing() {
        let err = run(&args(&["kerberos", "adcs"])).unwrap_err();
        assert!(err.contains("--ldap"), "{err}");
        let err = run(&args(&["kerberos", "adcs", "--ldap", "127.0.0.1:1"])).unwrap_err();
        assert!(err.contains("--domain"), "{err}");
    }

    #[test]
    fn a_mock_directory_reports_the_esc1_template() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else {
                return;
            };
            let mut buffer = [0u8; 4096];
            let _ = socket.read(&mut buffer);
            let _ = socket.write_all(&[
                0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
            ]);
            let _ = socket.read(&mut buffer);
            let mut reply = template_entry("Vulnerable", 1, 0, &["1.3.6.1.5.5.7.3.2"]);
            reply.extend(template_entry("Safe", 0, 0, &["1.3.6.1.5.5.7.3.1"]));
            reply.extend([
                0x30, 0x0c, 0x02, 0x01, 0x02, 0x65, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
            ]);
            let _ = socket.write_all(&reply);
        });
        fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if content.len() < 0x80 {
                out.push(content.len() as u8);
            } else {
                let bytes: Vec<u8> = content
                    .len()
                    .to_be_bytes()
                    .into_iter()
                    .skip_while(|b| *b == 0)
                    .collect();
                out.push(0x80 | bytes.len() as u8);
                out.extend(bytes);
            }
            out.extend_from_slice(content);
            out
        }
        fn template_entry(
            name: &str,
            name_flag: u32,
            enrollment_flag: u32,
            ekus: &[&str],
        ) -> Vec<u8> {
            let attribute = |kind: &str, values: &[String]| {
                let mut set = vec![];
                for value in values {
                    set.extend(tlv(0x04, value.as_bytes()));
                }
                let mut inner = tlv(0x04, kind.as_bytes());
                inner.extend(tlv(0x31, &set));
                tlv(0x30, &inner)
            };
            let mut attrs = vec![];
            attrs.extend(attribute("cn", &[name.to_string()]));
            attrs.extend(attribute(
                "msPKI-Certificate-Name-Flag",
                &[name_flag.to_string()],
            ));
            attrs.extend(attribute(
                "msPKI-Enrollment-Flag",
                &[enrollment_flag.to_string()],
            ));
            attrs.extend(attribute(
                "pKIExtendedKeyUsage",
                &ekus.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
            ));
            let mut body = tlv(0x04, name.as_bytes());
            body.extend(tlv(0x30, &attrs));
            let op = tlv(0x64, &body);
            let mut message = tlv(0x02, &[0x02]);
            message.extend(op);
            tlv(0x30, &message)
        }
        let dir = std::env::temp_dir().join(format!("ns-adcs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("adcs.txt");
        run(&args(&[
            "kerberos",
            "adcs",
            "--ldap",
            &format!("127.0.0.1:{}", addr.port()),
            "--domain",
            "corp.local",
            "--timeout",
            "5000",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(
            text.contains("2 template(s) inspected, 1 with a finding"),
            "{text}"
        );
        assert!(text.contains("ESC1"), "{text}");
        assert!(text.contains("Not evaluated: ESC4"), "{text}");
        assert!(text.contains("No certificate was requested"), "{text}");
        // An unflagged template is listed with the words "nothing notable".
        assert!(text.contains("Safe: nothing notable"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_kerberos_json_documents_match_their_schemas() {
        let kdc = std::net::SocketAddr::from(([10, 0, 0, 10], 88));
        let asrep =
            asrep_document(kdc, "corp.local", 2, &["alice".to_string()], 1, 0, 0, 1).unwrap();
        crate::ui::testutil::assert_schema("kerberos-asrep", &asrep);
        let accounts = vec![
            kerberos::Account {
                dn: "CN=alice,DC=corp".into(),
                sam: "alice".into(),
                spns: vec![],
                uac: 0x40_0000,
            },
            kerberos::Account {
                dn: "CN=svc_sql,DC=corp".into(),
                sam: "svc_sql".into(),
                spns: vec!["MSSQLSvc/db:1433".into()],
                uac: 0x200,
            },
        ];
        let roast = kerberos::directory::analyse("dc=corp,dc=local", accounts);
        let directory = directory_document("dc=corp,dc=local", &roast).unwrap();
        crate::ui::testutil::assert_schema("kerberos-directory", &directory);
        let report = kerberos::AdcsReport {
            base: "CN=Certificate Templates".into(),
            templates: vec![kerberos::Template {
                name: "Vulnerable".into(),
                display_name: "Vulnerable".into(),
                name_flag: 1,
                enrollment_flag: 0,
                ekus: vec![kerberos::adcs::EKU_CLIENT_AUTH.into()],
                ra_signatures: 0,
                authorised_signatures: 0,
            }],
            flagged: vec![kerberos::Template {
                name: "Vulnerable".into(),
                display_name: "Vulnerable".into(),
                name_flag: 1,
                enrollment_flag: 0,
                ekus: vec![kerberos::adcs::EKU_CLIENT_AUTH.into()],
                ra_signatures: 0,
                authorised_signatures: 0,
            }],
            authorities: vec![kerberos::adcs::Authority {
                name: "CORP-CA".into(),
                host: "ca.corp.local".into(),
                templates: vec!["Vulnerable".into()],
                findings: vec!["publishes the template \"Vulnerable\" (ESC1)".into()],
            }],
            authorities_unknown: None,
        };
        let adcs = adcs_document(&report).unwrap();
        crate::ui::testutil::assert_schema("kerberos-adcs", &adcs);
    }

    #[test]
    fn capturing_without_an_encrypted_destination_is_refused() {
        let err = run(&args(&[
            "kerberos",
            "asrep",
            "--kdc",
            "10.0.0.1",
            "--realm",
            "CORP.LOCAL",
            "--users",
            "alice",
            "--capture-hashes",
        ]))
        .unwrap_err();
        assert!(err.contains("--vault"), "{err}");
        assert!(err.contains("leak"), "{err}");
        // --vault without --capture-hashes is refused too: this command detects by default.
        let err = run(&args(&[
            "kerberos",
            "asrep",
            "--kdc",
            "10.0.0.1",
            "--realm",
            "CORP.LOCAL",
            "--users",
            "alice",
            "--vault",
            "x.nsvault",
        ]))
        .unwrap_err();
        assert!(err.contains("--capture-hashes"), "{err}");
    }

    #[test]
    fn a_capture_is_sealed_into_the_vault_and_never_printed() {
        let _env = crate::ui::testutil::env_lock();
        // A mock KDC whose AS-REP carries a marker that must not appear in the output.
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 4096];
            if let Ok((_, peer)) = socket.recv_from(&mut buffer) {
                // A valid AS-REP whose encrypted part carries a marker that must never be printed.
                let mut reply = vec![
                    0x6b, 0x20, 0x30, 0x1e, 0xa0, 0x03, 0x02, 0x01, 0x05, 0xa6, 0x17, 0x30, 0x15,
                    0xa0, 0x03, 0x02, 0x01, 0x12, 0xa2, 0x0e, 0x04, 0x0c,
                ];
                reply.extend_from_slice(b"SECRETMARKER");
                let _ = socket.send_to(&reply, peer);
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        });
        let dir = std::env::temp_dir().join(format!("ns-capture-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = dir.join("engagement.nsvault");
        let out = dir.join("asrep.txt");
        // Safety: this test owns the environment variable for its own process.
        unsafe { std::env::set_var("NETWORK_SCOPE_VAULT_PASSPHRASE", "correct horse") };
        run(&args(&[
            "kerberos",
            "asrep",
            "--kdc",
            &format!("127.0.0.1:{}", addr.port()),
            "--realm",
            "CORP.LOCAL",
            "--users",
            "alice",
            "--capture-hashes",
            "--vault",
            vault.to_str().unwrap(),
            "--engagement",
            "ACME",
            "--scope",
            "127.0.0.0/8",
            "--timeout",
            "1000",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("Captured 1 AS-REP blob(s)"), "{text}");
        assert!(
            !text.contains("SECRETMARKER"),
            "the blob must not be printed: {text}"
        );
        assert!(vault.exists(), "the vault container must exist");
        // The container is encrypted: the marker is not readable in it either.
        let raw = std::fs::read(&vault).unwrap();
        assert!(!raw.windows(12).any(|w| w == b"SECRETMARKER"));
        // And it opens with the passphrase.
        let opened = crate::vault::open(&vault, "correct horse").unwrap();
        assert_eq!(opened.files.len(), 1);
        assert!(
            opened.files[0].0.ends_with(".asrep.der"),
            "{:?}",
            opened.files[0].0
        );
        unsafe { std::env::remove_var("NETWORK_SCOPE_VAULT_PASSPHRASE") };
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_realm_must_look_like_a_realm() {
        let err = run(&args(&[
            "kerberos",
            "asrep",
            "--kdc",
            "10.0.0.1",
            "--realm",
            "not a realm!",
            "--users",
            "a",
        ]))
        .unwrap_err();
        assert!(err.contains("not a realm"), "{err}");
    }

    #[test]
    fn a_credentialed_directory_query_needs_the_lockout_policy() {
        // SAFETY: this test name is only read by this test.
        unsafe { std::env::set_var("NS_TEST_DIR_PW", "x") };
        let err = run(&args(&[
            "kerberos",
            "directory",
            "--ldap",
            "127.0.0.1:1",
            "--base",
            "dc=corp,dc=local",
            "--user",
            "alice",
            "--password-env",
            "NS_TEST_DIR_PW",
        ]))
        .unwrap_err();
        assert!(err.contains("unknown"), "{err}");
        assert!(err.contains("--lockout-threshold"), "{err}");
    }

    #[test]
    fn a_directory_threshold_of_one_refuses_the_bind() {
        unsafe { std::env::set_var("NS_TEST_DIR_PW", "x") };
        let err = run(&args(&[
            "kerberos",
            "directory",
            "--ldap",
            "127.0.0.1:1",
            "--base",
            "dc=corp,dc=local",
            "--user",
            "alice",
            "--password-env",
            "NS_TEST_DIR_PW",
            "--lockout-threshold",
            "1",
        ]))
        .unwrap_err();
        assert!(err.contains("single attempt"), "{err}");
    }

    #[test]
    fn a_credentialed_adcs_query_needs_the_lockout_policy() {
        unsafe { std::env::set_var("NS_TEST_DIR_PW", "x") };
        let err = run(&args(&[
            "kerberos",
            "adcs",
            "--ldap",
            "127.0.0.1:1",
            "--domain",
            "corp.local",
            "--user",
            "alice",
            "--password-env",
            "NS_TEST_DIR_PW",
        ]))
        .unwrap_err();
        assert!(err.contains("unknown"), "{err}");
        assert!(err.contains("--lockout-threshold"), "{err}");
    }

    #[test]
    fn an_anonymous_directory_query_needs_no_threshold() {
        // No --user: the query is anonymous, so the preflight does not apply. It must get as far as
        // the connection (which fails on the closed port), not refuse for a missing threshold.
        let err = run(&args(&[
            "kerberos",
            "directory",
            "--ldap",
            "127.0.0.1:1",
            "--base",
            "dc=corp,dc=local",
            "--timeout",
            "200",
        ]))
        .unwrap_err();
        assert!(err.contains("directory search failed"), "{err}");
        assert!(!err.contains("lockout"), "{err}");
    }

    #[test]
    fn an_anonymous_directory_query_is_not_blocked_by_the_credential_dial() {
        // --no-credentials forbids sending a credential; an anonymous search sends none.
        let err = run(&args(&[
            "kerberos",
            "directory",
            "--ldap",
            "127.0.0.1:1",
            "--base",
            "dc=corp,dc=local",
            "--timeout",
            "200",
            "--no-credentials",
        ]))
        .unwrap_err();
        assert!(err.contains("directory search failed"), "{err}");
        assert!(!err.contains("--no-credentials"), "{err}");
    }

    #[test]
    fn the_credential_dial_refuses_a_credentialed_directory_query() {
        unsafe { std::env::set_var("NS_TEST_DIR_PW", "x") };
        let err = run(&args(&[
            "kerberos",
            "directory",
            "--ldap",
            "127.0.0.1:1",
            "--base",
            "dc=corp,dc=local",
            "--user",
            "alice",
            "--password-env",
            "NS_TEST_DIR_PW",
            "--lockout-threshold",
            "5",
            "--no-credentials",
        ]))
        .unwrap_err();
        assert!(err.contains("needs credentials"), "{err}");
    }

    #[test]
    fn an_empty_password_is_refused_before_a_directory_bind() {
        unsafe { std::env::set_var("NS_TEST_EMPTY_DIR_PW", "") };
        let err = run(&args(&[
            "kerberos",
            "directory",
            "--ldap",
            "127.0.0.1:1",
            "--base",
            "dc=corp,dc=local",
            "--user",
            "alice",
            "--password-env",
            "NS_TEST_EMPTY_DIR_PW",
            "--lockout-threshold",
            "5",
            "--timeout",
            "200",
        ]))
        .unwrap_err();
        assert!(err.contains("unauthenticated bind"), "{err}");
    }

    #[test]
    fn a_public_directory_target_is_refused_by_the_scope_guard() {
        let status = run(&args(&[
            "kerberos",
            "directory",
            "--ldap",
            "8.8.8.8",
            "--base",
            "dc=corp,dc=local",
            "--scope",
            "10.0.0.0/8",
        ]))
        .unwrap();
        assert_eq!(status, ExitCode::Refused);
    }

    #[test]
    fn a_public_kdc_is_refused_by_the_scope_guard() {
        let status = run(&args(&[
            "kerberos",
            "asrep",
            "--kdc",
            "8.8.8.8",
            "--realm",
            "CORP.LOCAL",
            "--users",
            "alice",
            "--scope",
            "10.0.0.0/8",
        ]))
        .unwrap();
        assert_eq!(status, ExitCode::Refused);
    }
}
