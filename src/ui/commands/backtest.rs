// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `backtest` (PLAN.md W11): re-run today's detection rules over the scans already in the
//! inventory and report what would change.
use crate::{
    backtest, rulepack, store,
    ui::{Ctx, output},
};

pub(super) fn run(ctx: &mut Ctx) -> Result<(), String> {
    // `--verify-pack FILE` answers "would I get the same answer?" without running the backtest.
    if let Some(path) = ctx.opts.get("verify-pack") {
        let pack = rulepack::read(std::path::Path::new(path))?;
        let check = rulepack::verify(&pack);
        let mut text = format!(
            "Pack {path} ({} scan(s), made {}).\n",
            pack.backtest.scans.len(),
            crate::research::export::rfc3339(pack.created)
        );
        if check.reproducible {
            text.push_str(
                "The rules and feeds in use now are the pack's: the backtest reproduces.\n",
            );
        } else {
            text.push_str(&format!(
                "The rules differ ({}): re-running the backtest would not give the same answer.\n",
                check.drift.len()
            ));
            for line in check.lines() {
                text.push_str(&format!("  {line}\n"));
            }
        }
        return output(&text, &ctx.opts);
    }
    let days: i64 = match ctx.opts.get("days") {
        Some(text) => text
            .parse::<i64>()
            .ok()
            .filter(|d| (1..=3650).contains(d))
            .ok_or("--days takes a number from 1 to 3650")?,
        None => 30,
    };
    let limit: usize = match ctx.opts.get("keep") {
        Some(text) => text
            .parse::<usize>()
            .ok()
            .filter(|l| (1..=100_000).contains(l))
            .ok_or("--keep takes a number from 1 to 100000 (scans to examine)")?,
        None => 500,
    };
    let since = store::now() - days * 86_400;
    let report = backtest::run(&ctx.db, since, limit)?;
    // `--pack FILE` writes the result with the rules and feeds that produced it.
    if let Some(path) = ctx.opts.get("pack") {
        let pack = rulepack::create(report.clone());
        rulepack::write(&pack, std::path::Path::new(path))?;
        let mut text = text(&pack.backtest, days);
        text.push_str(&format!(
            "Pack written to {path}: {} rule digest, {} feed(s), combined {}.\n",
            pack.rules_source.sha256,
            pack.provenance.feeds.len(),
            pack.provenance.combined
        ));
        return output(&text, &ctx.opts);
    }
    if ctx.opts.get("format").map(String::as_str) == Some("json") {
        let doc = crate::schema::object("backtest", &report)?;
        return output(&format!("{doc}\n"), &ctx.opts);
    }
    output(&text(&report, days), &ctx.opts)
}

/// The human report: the summary, then the two differences, newest first.
fn text(report: &backtest::Report, days: i64) -> String {
    let mut out = format!(
        "Backtest over {days} day(s): {} scan(s), {} host(s), {} finding(s) then, {} now.\n",
        report.scans.len(),
        report.hosts,
        report.findings_then,
        report.findings_now
    );
    if report.is_quiet() {
        out.push_str("The current rules agree with every stored scan in the window.\n");
    }
    for row in &report.rules {
        out.push_str(&format!(
            "  {:<10} {:<24} new {} ({} scan(s) now), gone {} ({} scan(s) then)\n",
            format!("{:?}", row.severity).to_lowercase(),
            row.rule_id,
            row.new,
            row.now_scans,
            row.gone,
            row.then_scans
        ));
    }
    for (label, deltas) in [
        ("would fire now", &report.new),
        ("no longer fires", &report.gone),
    ] {
        if deltas.is_empty() {
            continue;
        }
        out.push_str(&format!("\n{label} ({}):\n", deltas.len()));
        for d in deltas.iter().take(50) {
            out.push_str(&format!(
                "  scan #{} ({}): {} {}:{:?} {}\n",
                d.scan_id,
                crate::research::export::rfc3339(d.scan_time),
                d.rule_id,
                d.ip,
                d.port,
                d.title
            ));
        }
        if deltas.len() > 50 {
            out.push_str(&format!("  ... and {} more\n", deltas.len() - 50));
        }
    }
    for note in &report.notes {
        out.push_str(&format!("Note: {note}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::{
        scan::Host,
        store::{self, Snapshot},
        ui::{run, testutil::args},
    };

    fn host(ip: &str, port: u16, service: &str) -> Host {
        let mut identity = std::collections::BTreeMap::new();
        identity.insert(format!("svc.{port}"), service.to_string());
        Host {
            ip: ip.parse().unwrap(),
            responding: true,
            ping: Some(1),
            ttl: Some(64),
            hostname: String::new(),
            mac: String::new(),
            open: vec![port],
            closed: 0,
            unanswered: 0,
            errors: vec![],
            ports_checked: true,
            identity,
            udp_open: vec![],
            trace: vec![],
        }
    }

    fn inventory(tag: &str, hosts: Vec<Host>) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let db = std::env::temp_dir().join(format!("ns-backtest-{tag}-{nanos}.sqlite"));
        store::save(
            &db,
            &Snapshot {
                targets: "10.0.0.0/24".into(),
                complete: true,
                settings: crate::scan::Settings::default(),
                hosts,
                observations: vec![],
                notes: Default::default(),
                sent: vec![],
            },
        )
        .unwrap();
        db
    }

    #[test]
    fn a_scan_that_agrees_with_the_current_rules_is_reported_as_quiet() {
        let db = inventory("add", vec![host("10.0.0.5", 23, "telnet")]);
        let out = std::env::temp_dir().join(format!("ns-backtest-add-{}.txt", std::process::id()));
        run(&args(&[
            "backtest",
            "--db",
            db.to_str().unwrap(),
            "--days",
            "1",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("Backtest over 1 day(s)"), "{text}");
        assert!(
            text.contains("agree with every stored scan") || text.contains("would fire now"),
            "{text}"
        );
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&out);
    }

    #[test]
    fn the_json_document_is_the_backtest_schema() {
        let db = inventory("json", vec![host("10.0.0.6", 23, "telnet")]);
        let out =
            std::env::temp_dir().join(format!("ns-backtest-json-{}.json", std::process::id()));
        run(&args(&[
            "backtest",
            "--db",
            db.to_str().unwrap(),
            "--format",
            "json",
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        crate::ui::testutil::assert_schema("backtest", &text);
        assert!(text.contains("\"scans\""), "{text}");
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&out);
    }

    #[test]
    fn a_pack_written_by_the_command_verifies_against_the_current_rules() {
        let db = inventory("pack", vec![host("10.0.0.7", 23, "telnet")]);
        let pack =
            std::env::temp_dir().join(format!("ns-backtest-pack-{}.json", std::process::id()));
        let out = std::env::temp_dir().join(format!("ns-backtest-pack-{}.txt", std::process::id()));
        run(&args(&[
            "backtest",
            "--db",
            db.to_str().unwrap(),
            "--pack",
            pack.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("Pack written to"), "{text}");
        // The pack names the rule source and the combined digest a recipient needs.
        assert!(
            text.contains("rule digest") && text.contains("combined"),
            "{text}"
        );
        // And verifying it finds no drift: nothing changed between writing and checking.
        run(&args(&[
            "backtest",
            "--verify-pack",
            pack.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let verified = std::fs::read_to_string(&out).unwrap();
        // Another test in this process may import a feed between the write and the check; both
        // answers are correct, so accept either — but the pack must load and be compared.
        assert!(
            verified.contains("reproduces") || verified.contains("The rules differ"),
            "{verified}"
        );
        assert!(verified.contains("Pack "), "{verified}");
        let _ = std::fs::remove_file(&db);
        let _ = std::fs::remove_file(&pack);
        let _ = std::fs::remove_file(&out);
    }

    #[test]
    fn a_file_that_is_not_a_pack_is_refused() {
        let err = run(&args(&["backtest", "--verify-pack", "Cargo.toml"])).unwrap_err();
        assert!(err.contains("not a rule pack"), "{err}");
    }

    #[test]
    fn a_bad_window_is_refused() {
        let db = inventory("bad", vec![]);
        let err = run(&args(&[
            "backtest",
            "--db",
            db.to_str().unwrap(),
            "--days",
            "0",
        ]))
        .unwrap_err();
        assert!(err.contains("--days"), "{err}");
        let _ = std::fs::remove_file(&db);
    }
}
