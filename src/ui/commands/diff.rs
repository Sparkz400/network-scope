// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `diff OLD_ID NEW_ID [--format lines|json|text] [--ignore KEY,KEY] [--fail-on-findings]`.
use crate::{
    risk, store,
    ui::{Ctx, ExitCode, args::min_severity, findings_exit, output},
};

pub(super) fn run(ctx: &mut Ctx) -> Result<(), String> {
    // `diff A B --ot` compares the OT identity of the devices instead of the hosts.
    if ctx.opts.contains_key("ot") {
        return ot_diff(ctx);
    }
    let opts = &ctx.opts;
    let ignore = store::IgnoreList::parse(opts.get("ignore").map(String::as_str).unwrap_or(""));
    let format = opts.get("format").map(String::as_str).unwrap_or("lines");
    // --min-severity only sets the threshold of --fail-on-findings; it does not filter
    // the output, and without the flag it is not read (existing calls are unchanged).
    let gate = if ctx.fail_on_findings() {
        Some(min_severity(opts)?)
    } else {
        None
    };
    let report = store::diff_report(&ctx.scan(0)?, &ctx.scan(1)?, &ignore)?;
    output(&store::render_diff(&report, format)?, opts)?;
    if let Some(min) = gate {
        ctx.status = findings_exit(true, new_findings_at_or_above(&report, min));
    }
    Ok(())
}
/// `diff LEFT RIGHT --ot`: the OT program/configuration diff of the two scans.
fn ot_diff(ctx: &mut Ctx) -> Result<(), String> {
    let (left_scan, right_scan) = (ctx.id(0)?, ctx.id(1)?);
    let report = crate::ot::diff::diff(&ctx.scan(0)?, &ctx.scan(1)?, left_scan, right_scan);
    // The exit gate is computed before the output branch: a JSON caller with
    // `--fail-on-findings` must get the same status the text caller gets.
    let gated = ctx.fail_on_findings() && !report.is_quiet();
    if ctx.opts.get("format").map(String::as_str) == Some("json") {
        let doc = crate::schema::object("ot-program-diff", &report)?;
        output(&format!("{doc}\n"), &ctx.opts)?;
    } else {
        output(&crate::ot::diff::text(&report), &ctx.opts)?;
    }
    // The same exit gate the host diff offers: a change is a finding-level event.
    if gated {
        ctx.status = ExitCode::Findings;
    }
    Ok(())
}

/// New findings of a diff at or above `min`: what `diff --fail-on-findings` gates on. Changed
/// hosts or ports, resolved findings, findings the new scan did not re-check and findings a
/// vendor statement clears (VEX) do not count.
fn new_findings_at_or_above(report: &store::DiffReport, min: risk::Severity) -> usize {
    report
        .new_findings
        .iter()
        .filter(|f| f.severity >= min && !f.cleared_by_vex())
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        scan,
        ui::{
            run,
            testutil::{args, tui_host},
        },
    };
    use std::collections::BTreeMap;

    #[test]
    fn the_ot_diff_reports_a_firmware_change_from_two_stored_scans() {
        let dir = std::env::temp_dir().join(format!("ns-ot-diff-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("inventory.sqlite");
        let host = |revision: &str| {
            let mut h = tui_host("10.0.0.5", vec![44818]);
            h.identity
                .insert("ENIP.product_name".into(), "CompactLogix".into());
            h.identity.insert("ENIP.revision".into(), revision.into());
            h
        };
        let snapshot = |hosts: Vec<scan::Host>| store::Snapshot {
            sent: vec![],
            targets: "10.0.0.5".into(),
            complete: true,
            settings: scan::Settings::default(),
            hosts,
            observations: vec![],
            notes: BTreeMap::new(),
        };
        let old = store::save(&db, &snapshot(vec![host("32.011")])).unwrap();
        let new = store::save(&db, &snapshot(vec![host("33.001")])).unwrap();
        let out = dir.join("ot.txt");
        run(&args(&[
            "diff",
            &old.to_string(),
            &new.to_string(),
            "--ot",
            "--db",
            db.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(text.contains("firmware"), "{text}");
        assert!(text.contains("32.011 -> 33.001"), "{text}");
        assert!(text.contains("does not prove"), "{text}");
        // And the JSON is the registered schema.
        run(&args(&[
            "diff",
            &old.to_string(),
            &new.to_string(),
            "--ot",
            "--format",
            "json",
            "--db",
            db.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
        ]))
        .unwrap();
        let json = std::fs::read_to_string(&out).unwrap();
        crate::ui::testutil::assert_schema("ot-program-diff", &json);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_gate_counts_new_findings_at_or_above_the_threshold() {
        let snapshot = |hosts: Vec<scan::Host>| store::Snapshot {
            sent: vec![],
            targets: "10.0.0.2".into(),
            complete: true,
            settings: scan::Settings::default(),
            hosts,
            observations: vec![],
            notes: BTreeMap::new(),
        };
        let quiet = snapshot(vec![tui_host("10.0.0.2", vec![])]);
        let telnet = snapshot(vec![tui_host("10.0.0.2", vec![23])]);
        let ignore = store::IgnoreList::new(&[]);
        let appeared = store::diff_report(&quiet, &telnet, &ignore).unwrap();
        let high = risk::Severity::High;
        assert!(new_findings_at_or_above(&appeared, risk::Severity::Info) >= 1);
        assert!(
            new_findings_at_or_above(&appeared, high) >= 1,
            "telnet is high"
        );
        assert_eq!(
            new_findings_at_or_above(&appeared, risk::Severity::Critical),
            0
        );
        // A finding that went away is not "found": only new findings count.
        let resolved = store::diff_report(&telnet, &quiet, &ignore).unwrap();
        assert_eq!(new_findings_at_or_above(&resolved, risk::Severity::Info), 0);
        // Unchanged scans report nothing new.
        let same = store::diff_report(&telnet, &telnet, &ignore).unwrap();
        assert_eq!(new_findings_at_or_above(&same, risk::Severity::Info), 0);
    }
}
