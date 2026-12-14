// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `vault seal|open|verify|info|shred` (PLAN.md W12): engagement containers.
//!
//! The passphrase never comes from the command line: it is read from the variable named by
//! `--passphrase-env`, so it stays out of the shell history and the process list (the same rule the
//! SNMP community follows).
use crate::ui::{Ctx, ExitCode, output};
use crate::vault::{self, SealOptions, Tier};
use std::path::Path;

pub(super) fn run(ctx: &mut Ctx) -> Result<(), String> {
    match ctx.pos.first().map(String::as_str) {
        Some("seal") => seal(ctx),
        Some("open") => open(ctx),
        Some("verify") => verify(ctx),
        Some("info") => info(ctx),
        Some("shred") => shred(ctx),
        Some("audit") => audit(ctx),
        Some("rotate") => rotate(ctx),
        Some("close") => close(ctx),
        Some(other) => Err(format!(
            "Unknown vault action {other}; use seal, open, verify, info, shred, audit, rotate or close"
        )),
        None => Err(
            "vault needs an action: seal, open, verify, info, shred, audit, rotate or close".into(),
        ),
    }
}

fn passphrase(ctx: &Ctx) -> Result<String, String> {
    let name = ctx
        .opts
        .get("passphrase-env")
        .map(String::as_str)
        .unwrap_or("NETWORK_SCOPE_PASSPHRASE");
    let value = std::env::var(name).map_err(|_| {
        format!(
            "The passphrase must be in the environment variable {name} (never on the command line)"
        )
    })?;
    if value.is_empty() {
        return Err(format!("The variable {name} is empty"));
    }
    Ok(value)
}

fn files(ctx: &Ctx) -> Vec<std::path::PathBuf> {
    ctx.pos
        .iter()
        .skip(1)
        .filter(|s| !s.starts_with("--"))
        .map(std::path::PathBuf::from)
        .collect()
}

fn seal(ctx: &mut Ctx) -> Result<(), String> {
    let input = files(ctx);
    if input.is_empty() {
        return Err("vault seal needs at least one file to seal".into());
    }
    let out = ctx
        .opts
        .get("output")
        .ok_or("vault seal needs --output FILE")?
        .clone();
    let tier = ctx
        .opts
        .get("tier")
        .map(|t| Tier::parse(t).ok_or_else(|| format!("Unknown --tier {t}; use 0, 1, 2 or 3")))
        .transpose()?
        .unwrap_or(Tier::T0);
    let engagement = ctx
        .opts
        .get("engagement")
        .cloned()
        .ok_or("vault seal needs --engagement NAME")?;
    let options = SealOptions {
        tier,
        engagement,
        expires: None,
    };
    let phrase = passphrase(ctx)?;
    let receipt = vault::seal(&input, Path::new(&out), &phrase, &options)?;
    let text = format!(
        "Sealed {} file(s) ({} with content) into {}\n  engagement: {}\n  tier: {} - {}\n  sha256: {}\n  \
         bytes: {}\n  header digest: {}",
        receipt.files,
        receipt.stored,
        out,
        receipt.header.engagement,
        receipt.header.tier.id(),
        receipt.header.tier.describe(),
        receipt.sha256,
        receipt.header.bytes,
        receipt.header.digest
    );
    output(&text, &std::collections::BTreeMap::new())
}

fn open(ctx: &mut Ctx) -> Result<(), String> {
    let input = files(ctx);
    let path = input.first().ok_or("vault open needs a container file")?;
    let out = ctx
        .opts
        .get("output")
        .ok_or("vault open needs --output DIR")?;
    let phrase = passphrase(ctx)?;
    let opened = vault::open(path, &phrase)?;
    std::fs::create_dir_all(out).map_err(|e| format!("{out}: {e}"))?;
    for (name, bytes) in &opened.files {
        let target = Path::new(out).join(name);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        std::fs::write(&target, bytes).map_err(|e| format!("{}: {e}", target.display()))?;
    }
    let text = format!(
        "Opened engagement {} (tier {} - {})\n  {} file(s) listed, {} written to {}\n  created: {}",
        opened.manifest.engagement,
        opened.header.tier.id(),
        opened.header.tier.describe(),
        opened.manifest.files.len(),
        opened.files.len(),
        out,
        opened.header.created
    );
    output(&text, &std::collections::BTreeMap::new())
}

fn verify(ctx: &mut Ctx) -> Result<(), String> {
    let input = files(ctx);
    let path = input.first().ok_or("vault verify needs a container file")?;
    let phrase = passphrase(ctx)?;
    let header = vault::verify(path, &phrase)?;
    let text = format!(
        "Vault verifies: engagement {}, tier {} - {}, {} bytes, created {}",
        header.engagement,
        header.tier.id(),
        header.tier.describe(),
        header.bytes,
        header.created
    );
    output(&text, &std::collections::BTreeMap::new())
}

fn info(ctx: &mut Ctx) -> Result<(), String> {
    let input = files(ctx);
    let path = input.first().ok_or("vault info needs a container file")?;
    let header = vault::read_header(path)?;
    let text = format!(
        "Vault {}\n  tier: {} - {}\n  created: {}\n  expires: {}\n  iterations: {}\n  bytes: {}\n  \
         digest: {}",
        path.display(),
        header.tier.id(),
        header.tier.describe(),
        header.created,
        header
            .expires
            .map_or_else(|| "never".to_string(), |e| e.to_string()),
        header.iterations,
        header.bytes,
        header.digest
    );
    output(&text, &std::collections::BTreeMap::new())
}

fn shred(ctx: &mut Ctx) -> Result<(), String> {
    let input = files(ctx);
    let path = input.first().ok_or("vault shred needs a container file")?;
    let receipt = vault::shred(path)?;
    let text = format!(
        "Shredded {}\n  bytes: {}\n  pre-shred sha256: {}\n  overwrite sha256: {}\n  note: {}",
        receipt.path, receipt.bytes, receipt.pre_sha256, receipt.overwrite_sha256, receipt.note
    );
    ctx.status = ExitCode::Success;
    output(&text, &std::collections::BTreeMap::new())
}

/// `vault audit [SCAN]`: what an adversary would do with this engagement (PLAN.md W12).
///
/// Reads a stored scan and ranks the attack surface. It sends nothing, so it runs on the machine
/// that holds the database, not on the network.
fn audit(ctx: &mut Ctx) -> Result<(), String> {
    let (id, snapshot) = match ctx.id(1) {
        Ok(id) => (id, crate::store::load(&ctx.db, id)?),
        Err(_) => {
            let id = crate::store::latest_complete_id(&ctx.db)?
                .ok_or("There is no complete scan to audit; run a scan first or name a scan id")?;
            (id, crate::store::load(&ctx.db, id)?)
        }
    };
    let surface = crate::audit::audit(&snapshot);
    if ctx.opts.get("format").map(String::as_str) == Some("json") {
        return output(
            &crate::schema::object("attack-surface", &surface)?,
            &ctx.opts,
        );
    }
    let mut text = format!("Scan #{id}, {} target(s)\n\n", snapshot.targets);
    text.push_str(&surface.text());
    text.push_str(
        "\nThis is what the engagement would hand an attacker; seal it at the tier the engagement \
         contract allows.\n",
    );
    output(&text, &ctx.opts)
}

/// `vault rotate`: re-seal the container under a new passphrase, keeping content and metadata.
///
/// The old passphrase comes from `NETWORK_SCOPE_VAULT_PASSPHRASE` and the new one from
/// `NETWORK_SCOPE_VAULT_NEW_PASSPHRASE`: neither is ever a command-line argument.
/// `vault close DIR --output FILE [--engagement NAME] [--tier N] [--keep-plaintext]`: seal every
/// file the engagement left outside its container, then shred the plaintext.
fn close(ctx: &mut Ctx) -> Result<(), String> {
    let dir = ctx
        .pos
        .get(1)
        .ok_or("vault close needs an engagement directory: vault close DIR --vault FILE")?;
    // `--vault FILE` names the container, like `vault rotate`: `--output` stays the text report.
    let out = ctx
        .opts
        .get("vault")
        .ok_or("vault close needs --vault FILE (the container)")?
        .clone();
    let engagement = ctx
        .opts
        .get("engagement")
        .cloned()
        .unwrap_or_else(|| "engagement".to_string());
    let tier = ctx
        .opts
        .get("tier")
        .map(|t| Tier::parse(t).ok_or_else(|| format!("Unknown --tier {t}; use 0, 1, 2 or 3")))
        .transpose()?
        .unwrap_or(Tier::T0);
    // `--dry-run` says what would be sealed and shreds nothing.
    if ctx.opts.contains_key("dry-run") {
        let (found, left) = vault::strays(Path::new(dir), Path::new(&out))?;
        let mut text = format!(
            "Closing {}: {} file(s) would be sealed ({} bytes), {} left alone.\n",
            dir,
            found.len(),
            found.iter().map(|f| f.bytes).sum::<u64>(),
            left.len()
        );
        for stray in &found {
            text.push_str(&format!("  {}\n", stray.path));
        }
        for (path, why) in &left {
            text.push_str(&format!("  {path}: {why}\n"));
        }
        text.push_str("Nothing was sealed, shredded or written (--dry-run).\n");
        return output(&text, &ctx.opts);
    }
    let phrase = passphrase(ctx)?;
    let shred = !ctx.opts.contains_key("keep-plaintext");
    let report = vault::close(
        Path::new(dir),
        Path::new(&out),
        &phrase,
        &engagement,
        tier,
        shred,
    )?;
    let mut text = format!(
        "Closed {}: {} file(s) sealed into {}, {} already there, {}.\n",
        dir,
        report.sealed.len(),
        report.container,
        report.already_sealed.len(),
        if report.shredded > 0 {
            format!("{} plaintext file(s) shredded", report.shredded)
        } else {
            "plaintext kept".to_string()
        }
    );
    for stray in &report.sealed {
        text.push_str(&format!(
            "  sealed {} ({} bytes)\n",
            stray.path, stray.bytes
        ));
    }
    for (path, why) in &report.left {
        text.push_str(&format!("  left {path}: {why}\n"));
    }
    for note in &report.notes {
        text.push_str(&format!("Note: {note}\n"));
    }
    if !report.clean {
        ctx.status = ExitCode::Error;
        text.push_str("The engagement is NOT closed: plaintext is still in the directory.\n");
    }
    output(&text, &ctx.opts)
}

fn rotate(ctx: &mut Ctx) -> Result<(), String> {
    let path = ctx
        .opts
        .get("vault")
        .cloned()
        .ok_or("vault rotate needs --vault FILE")?;
    let path = std::path::PathBuf::from(path);
    let old = std::env::var("NETWORK_SCOPE_VAULT_PASSPHRASE").map_err(|_| {
        "The current passphrase must be in NETWORK_SCOPE_VAULT_PASSPHRASE (never on the command line)"
            .to_string()
    })?;
    let new = std::env::var("NETWORK_SCOPE_VAULT_NEW_PASSPHRASE").map_err(|_| {
        "The new passphrase must be in NETWORK_SCOPE_VAULT_NEW_PASSPHRASE (never on the command line)"
            .to_string()
    })?;
    let rotation = crate::vault::rotate(&path, &old, &new)?;
    if ctx.opts.get("format").map(String::as_str) == Some("json") {
        let doc = format!(
            "{}\n",
            crate::schema::object(
                "vault-rotation",
                &serde_json::json!({
                    "path": path.display().to_string(),
                    "files": rotation.files,
                    "digest": rotation.digest,
                    "previous": rotation.previous,
                })
            )?
        );
        return output(&doc, &ctx.opts);
    }
    output(
        &format!(
            "Rotated {} ({} file(s))\n  previous container: {}\n  new container:      {}\n\
             The old passphrase no longer opens it. Keep the new one the same way you kept the old.\n",
            path.display(),
            rotation.files,
            rotation.previous,
            rotation.digest
        ),
        &ctx.opts,
    )
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_rotation_reattaches_the_container_to_a_new_passphrase() {
        let _env = crate::ui::testutil::env_lock();
        let dir = std::env::temp_dir().join(format!("ns-vrot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engagement.nsvault");
        let source = dir.join("notes.txt");
        std::fs::write(&source, "notes").unwrap();
        let options = crate::vault::SealOptions {
            tier: crate::vault::Tier::T0,
            engagement: "ACME".into(),
            expires: None,
        };
        crate::vault::seal(&[source], &path, "old pass", &options).unwrap();
        // Safety: this test owns the variables for its own process.
        unsafe {
            std::env::set_var("NETWORK_SCOPE_VAULT_PASSPHRASE", "old pass");
            std::env::set_var("NETWORK_SCOPE_VAULT_NEW_PASSPHRASE", "new pass");
        }
        run(&args(&[
            "vault",
            "rotate",
            "--vault",
            path.to_str().unwrap(),
        ]))
        .unwrap();
        unsafe {
            std::env::remove_var("NETWORK_SCOPE_VAULT_PASSPHRASE");
            std::env::remove_var("NETWORK_SCOPE_VAULT_NEW_PASSPHRASE");
        }
        assert!(crate::vault::open(&path, "old pass").is_err());
        assert!(crate::vault::open(&path, "new pass").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rotation_without_the_environment_passphrases_is_refused() {
        let _env = crate::ui::testutil::env_lock();
        let err = run(&args(&["vault", "rotate", "--vault", "x.nsvault"])).unwrap_err();
        assert!(err.contains("NETWORK_SCOPE_VAULT_PASSPHRASE"), "{err}");
        let err = run(&args(&["vault", "rotate"])).unwrap_err();
        assert!(err.contains("--vault"), "{err}");
    }
    use crate::ui::{run, testutil::args};

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ns-vault-cli-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_vault_round_trips_through_the_command_line() {
        let _env = crate::ui::testutil::env_lock();
        let d = dir("rt");
        let input = d.join("hosts.txt");
        std::fs::write(&input, "gw 00:11:22:33:44:55\n").unwrap();
        let container = d.join("acme.nsv");
        // SAFETY: the test sets a process-wide variable; the core vault tests do not read it.
        unsafe { std::env::set_var("NS_TEST_VAULT_PASS", "correct horse") };
        run(&args(&[
            "vault",
            "seal",
            input.to_str().unwrap(),
            "--output",
            container.to_str().unwrap(),
            "--engagement",
            "acme-q4",
            "--passphrase-env",
            "NS_TEST_VAULT_PASS",
        ]))
        .unwrap();
        assert!(container.is_file());
        run(&args(&[
            "vault",
            "verify",
            container.to_str().unwrap(),
            "--passphrase-env",
            "NS_TEST_VAULT_PASS",
        ]))
        .unwrap();
        let out = d.join("opened");
        run(&args(&[
            "vault",
            "open",
            container.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
            "--passphrase-env",
            "NS_TEST_VAULT_PASS",
        ]))
        .unwrap();
        assert_eq!(
            std::fs::read(out.join("hosts.txt")).unwrap(),
            std::fs::read(&input).unwrap()
        );
        // The header is readable without the passphrase.
        run(&args(&["vault", "info", container.to_str().unwrap()])).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_missing_passphrase_variable_is_refused_before_anything_is_written() {
        let d = dir("nopass");
        let input = d.join("a.txt");
        std::fs::write(&input, "x").unwrap();
        let err = run(&args(&[
            "vault",
            "seal",
            input.to_str().unwrap(),
            "--output",
            d.join("v.nsv").to_str().unwrap(),
            "--engagement",
            "x",
            "--passphrase-env",
            "NS_TEST_VAULT_UNSET_VARIABLE",
        ]))
        .unwrap_err();
        assert!(err.contains("NS_TEST_VAULT_UNSET_VARIABLE"), "{err}");
        assert!(!d.join("v.nsv").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_audit_ranks_what_an_attacker_would_take_first() {
        let d = dir("audit");
        let db = d.join("scans.db");
        let host = |ip: u8, open: Vec<u16>| crate::scan::Host {
            ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, ip)),
            responding: true,
            ping: None,
            ttl: None,
            hostname: String::new(),
            mac: String::new(),
            open,
            closed: 0,
            unanswered: 0,
            errors: vec![],
            ports_checked: true,
            identity: Default::default(),
            udp_open: vec![],
            trace: vec![],
        };
        let snapshot = crate::store::Snapshot {
            targets: "10.0.0.0/24".into(),
            complete: true,
            settings: crate::scan::Settings::default(),
            hosts: vec![host(10, vec![88, 389, 445]), host(20, vec![502])],
            observations: vec![],
            notes: Default::default(),
            sent: vec![],
        };
        let id = crate::store::save(&db, &snapshot).unwrap();
        let out = d.join("audit.txt");
        run(&args(&[
            "vault",
            "audit",
            &id.to_string(),
            "--db",
            db.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains(&format!("Scan #{id}")), "{text:.200}");
        assert!(text.contains("tier0"), "{text:.400}");
        assert!(text.contains("next:"), "{text:.400}");
        assert!(text.contains("read-only"), "{text:.600}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn unknown_actions_and_tiers_are_refused() {
        assert!(run(&args(&["vault", "nope"])).is_err());
        assert!(run(&args(&["vault"])).is_err());
        let d = dir("tier");
        let input = d.join("a.txt");
        std::fs::write(&input, "x").unwrap();
        assert!(
            run(&args(&[
                "vault",
                "seal",
                input.to_str().unwrap(),
                "--output",
                d.join("v.nsv").to_str().unwrap(),
                "--engagement",
                "x",
                "--tier",
                "9",
                "--passphrase-env",
                "NS_TEST_VAULT_UNSET_VARIABLE",
            ]))
            .is_err()
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An engagement directory with two loose files and a container path beside it.
    fn closed_fixture(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ns-vault-close-{tag}-{nanos}"));
        std::fs::create_dir_all(dir.join("reports")).unwrap();
        std::fs::write(dir.join("notes.md"), "notes").unwrap();
        std::fs::write(dir.join("reports/report.html"), "<html></html>").unwrap();
        let container = dir.join("engagement.nsvault");
        (dir, container)
    }

    #[test]
    fn closing_seals_the_strays_and_reports_them() {
        let _env = crate::ui::testutil::env_lock();
        let (dir, container) = closed_fixture("seal");
        let phrase = "test phrase";
        // SAFETY: this test sets the variable for its own process and reads it back immediately.
        unsafe { std::env::set_var("NS_VERIFY_PASSPHRASE_CLOSE", phrase) };
        crate::ui::run(&args(&[
            "vault",
            "close",
            dir.to_str().unwrap(),
            "--vault",
            container.to_str().unwrap(),
            "--engagement",
            "ACME",
            "--passphrase-env",
            "NS_VERIFY_PASSPHRASE_CLOSE",
        ]))
        .unwrap();
        // The container is the deliverable; the plaintext is gone and the counts go to stdout.
        assert!(container.exists(), "the container was written");
        assert!(!dir.join("notes.md").exists(), "the plaintext is gone");
        assert!(!dir.join("reports/report.html").exists());
        let opened = crate::vault::open(&container, phrase).unwrap();
        assert_eq!(opened.manifest.engagement, "ACME");
        assert_eq!(opened.files.len(), 2, "{:?}", opened.files);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_dry_run_seals_nothing_and_says_what_it_would_do() {
        let _env = crate::ui::testutil::env_lock();
        let (dir, container) = closed_fixture("dry");
        crate::ui::run(&args(&[
            "vault",
            "close",
            dir.to_str().unwrap(),
            "--vault",
            container.to_str().unwrap(),
            "--dry-run",
        ]))
        .unwrap();
        assert!(dir.join("notes.md").exists(), "a dry run keeps every file");
        assert!(!container.exists(), "a dry run writes no container");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
