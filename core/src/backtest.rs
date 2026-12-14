// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Backtesting the detection rules against what the inventory already recorded (PLAN.md W11).
//!
//! A rule change is a claim: "this scan would have found more", or "this one would have been
//! quieter". This module tests the claim against the scans already in the inventory — it re-runs
//! the current rules over each stored snapshot and compares the result with what that scan reported
//! when it was saved. What comes back is the difference, per scan: findings the current rules raise
//! that the old ones did not, and findings the old rules raised that the current ones no longer do.
//!
//! Two honest limits, both structural rather than temporary. A scan only stored what the rules of
//! that day found, so "a finding the old rules missed" can only be known if the *data* behind it was
//! stored too: this compares rule output, not raw observations, and a rule whose input was never
//! kept cannot be backtested — such scans are counted and named. And the current rules read the
//! current CVE/NVD/CSAF feeds, so a feed refresh shows up as new findings exactly as it would in a
//! live scan; that is the point, but it means a delta is "the rules of today" against "the rules of
//! that day", not an isolated rule change.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;

use crate::risk::{self, Finding, Severity};
use serde::{Deserialize, Serialize};

/// One finding of the difference, with the scan it belongs to.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Delta {
    pub scan_id: i64,
    pub scan_time: i64,
    pub rule_id: String,
    pub severity: Severity,
    pub title: String,
    pub ip: IpAddr,
    pub port: Option<u16>,
    pub evidence: String,
}

/// What one rule did across the window.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RuleRow {
    pub rule_id: String,
    pub severity: Severity,
    /// Scans in which the current rules raise it.
    pub now_scans: usize,
    /// Scans in which the stored findings had it.
    pub then_scans: usize,
    /// Findings it raises now that the stored findings did not have.
    pub new: usize,
    /// Stored findings of it that the current rules no longer raise.
    pub gone: usize,
}

/// The result of one backtest run.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    /// The scans examined, oldest first.
    pub scans: Vec<i64>,
    /// Scans whose stored findings could not be read (no research tables yet, or a scan saved by an
    /// older build): counted, and their deltas are not claimed.
    pub without_stored_findings: usize,
    /// Findings the current rules raise that the scan did not report.
    pub new: Vec<Delta>,
    /// Findings the scan reported that the current rules no longer raise.
    pub gone: Vec<Delta>,
    /// One row per rule involved in either difference.
    pub rules: Vec<RuleRow>,
    /// Hosts and findings the run touched, for the summary line.
    pub hosts: usize,
    pub findings_now: usize,
    pub findings_then: usize,
    /// What the run could not do, in words a report can print.
    pub notes: Vec<String>,
}

impl Report {
    /// True when the current rules agree with every stored scan in the window.
    pub fn is_quiet(&self) -> bool {
        self.new.is_empty() && self.gone.is_empty()
    }
}

/// The identity of a finding within a scan: a rule, a host and (when the rule is about one) a port.
fn key(f: &Finding) -> (String, IpAddr, Option<u16>) {
    (f.id.clone(), f.ip, f.port)
}

/// Re-runs the current rules over every stored scan at or after `since` and reports the difference.
///
/// `limit` bounds how many scans are examined (newest last, as [`crate::research::scans_since`]
/// returns them). A missing inventory is an error; an inventory with no scans in the window is an
/// empty report, not an error.
pub fn run(db: &Path, since: i64, limit: usize) -> Result<Report, String> {
    let mut report = Report {
        scans: vec![],
        without_stored_findings: 0,
        new: vec![],
        gone: vec![],
        rules: vec![],
        hosts: 0,
        findings_now: 0,
        findings_then: 0,
        notes: vec![],
    };
    let scans = crate::research::scans_since(db, since, limit)?;
    if scans.is_empty() {
        report
            .notes
            .push("no stored scan in the window".to_string());
        return Ok(report);
    }
    // Per rule: scans touched now / then and the delta counts.
    let mut rows: BTreeMap<String, RuleRow> = BTreeMap::new();
    let mut now_scans: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
    let mut then_scans: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
    for (scan_id, scan_time) in scans {
        report.scans.push(scan_id);
        let snapshot = match crate::store::load(db, scan_id) {
            Ok(s) => s,
            Err(e) if crate::store::is_missing_scan(&e) => {
                report
                    .notes
                    .push(format!("scan {scan_id} was deleted while backtesting"));
                continue;
            }
            Err(e) => return Err(format!("scan {scan_id}: {e}")),
        };
        report.hosts += snapshot.hosts.len();
        let now = risk::analyze(&snapshot.hosts);
        let stored = match crate::research::stored_findings(db, scan_id) {
            Ok(f) => f,
            Err(_) => {
                report.without_stored_findings += 1;
                continue;
            }
        };
        report.findings_now += now.len();
        report.findings_then += stored.len();
        let now_keys: BTreeSet<(String, IpAddr, Option<u16>)> = now.iter().map(key).collect();
        let then_keys: BTreeSet<(String, IpAddr, Option<u16>)> = stored
            .iter()
            .map(|f| {
                (
                    f.rule_id.clone(),
                    f.ip.parse()
                        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                    f.port,
                )
            })
            .collect();
        for f in &now {
            now_scans.entry(f.id.clone()).or_default().insert(scan_id);
            if !then_keys.contains(&key(f)) {
                report.new.push(delta(f, scan_id, scan_time));
                rows.entry(f.id.clone()).or_insert_with(|| row_for(f)).new += 1;
            }
        }
        for f in &stored {
            then_scans
                .entry(f.rule_id.clone())
                .or_default()
                .insert(scan_id);
            let ip =
                f.ip.parse()
                    .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
            if !now_keys.contains(&(f.rule_id.clone(), ip, f.port)) {
                report.gone.push(Delta {
                    scan_id,
                    scan_time,
                    rule_id: f.rule_id.clone(),
                    severity: parse_severity(&f.severity),
                    title: f.title.clone(),
                    ip,
                    port: f.port,
                    evidence: f.evidence.clone(),
                });
                rows.entry(f.rule_id.clone())
                    .or_insert_with(|| RuleRow {
                        rule_id: f.rule_id.clone(),
                        severity: parse_severity(&f.severity),
                        now_scans: 0,
                        then_scans: 0,
                        new: 0,
                        gone: 0,
                    })
                    .gone += 1;
            }
        }
    }
    // Fill the per-rule scan counts after the loop: both maps are complete by then.
    for row in rows.values_mut() {
        row.now_scans = now_scans.get(&row.rule_id).map_or(0, BTreeSet::len);
        row.then_scans = then_scans.get(&row.rule_id).map_or(0, BTreeSet::len);
    }
    report.rules = rows.into_values().collect();
    report.rules.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    // The deltas are most useful newest first.
    report
        .new
        .sort_by_key(|d| std::cmp::Reverse((d.scan_time, d.rule_id.clone())));
    report
        .gone
        .sort_by_key(|d| std::cmp::Reverse((d.scan_time, d.rule_id.clone())));
    if report.without_stored_findings > 0 {
        report.notes.push(format!(
            "{} scan(s) have no stored findings (saved before the research tables, or before this \
             rule engine); they are counted but cannot be backtested",
            report.without_stored_findings
        ));
    }
    Ok(report)
}

fn row_for(f: &Finding) -> RuleRow {
    RuleRow {
        rule_id: f.id.clone(),
        severity: f.severity,
        now_scans: 0,
        then_scans: 0,
        new: 0,
        gone: 0,
    }
}

fn delta(f: &Finding, scan_id: i64, scan_time: i64) -> Delta {
    Delta {
        scan_id,
        scan_time,
        rule_id: f.id.clone(),
        severity: f.severity,
        title: f.title.clone(),
        ip: f.ip,
        port: f.port,
        evidence: f.evidence.clone(),
    }
}

fn parse_severity(text: &str) -> Severity {
    match text {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::Host;
    use crate::store::Snapshot;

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

    /// A unique inventory path for one test, removed on drop.
    struct Db(std::path::PathBuf);

    impl Drop for Db {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn db_path(tag: &str) -> Db {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Db(std::env::temp_dir().join(format!(
            "netscope-backtest-{tag}-{}-{nanos}.sqlite",
            std::process::id()
        )))
    }

    /// Saves one scan the way a scan does, then reports its findings as already stored.
    fn inventory(hosts: Vec<Host>, stored: &[(&str, &str, u16, &str)]) -> (Db, std::path::PathBuf) {
        let dir = db_path("inventory");
        let db = dir.0.clone();
        let snapshot = Snapshot {
            targets: "127.0.0.1".into(),
            complete: true,
            settings: crate::scan::Settings::default(),
            hosts,
            observations: vec![],
            notes: Default::default(),
            sent: vec![],
        };
        let findings = risk::analyze(&snapshot.hosts);
        let id = crate::store::save(&db, &snapshot).unwrap();
        // `store::save` writes today's findings; replace them with the scenario's "then" set.
        let c = rusqlite::Connection::open(&db).unwrap();
        c.execute("DELETE FROM findings WHERE scan_id = ?1", [id])
            .unwrap();
        for (rule, ip, port, title) in stored {
            c.execute(
                "INSERT INTO findings(id,scan_id,scan_time,ip,port,severity,rule_id,title,cve,evidence,confidence,kev,epss) \
                 VALUES(NULL,?1,?2,?3,?4,'medium',?5,?6,'','stored',50,0,NULL)",
                rusqlite::params![id, 1_700_000_000i64, ip, *port as i64, rule, title],
            )
            .unwrap();
        }
        let _ = findings;
        (dir, db)
    }

    #[test]
    fn a_rule_the_stored_scan_did_not_have_is_reported_as_new() {
        let (dir, db) = inventory(vec![host("127.0.0.1", 23, "telnet")], &[]);
        let report = run(&db, 0, 100).unwrap();
        assert!(!report.is_quiet(), "{report:?}");
        assert!(
            report.new.iter().any(|d| d.rule_id.contains("telnet")),
            "the telnet rule should be new: {:?}",
            report.new
        );
        drop(dir);
    }

    #[test]
    fn a_stored_finding_the_current_rules_do_not_raise_is_reported_as_gone() {
        let (dir, db) = inventory(
            vec![host("127.0.0.1", 443, "https")],
            &[(
                "retired-rule",
                "127.0.0.1",
                443,
                "A rule that no longer exists",
            )],
        );
        let report = run(&db, 0, 100).unwrap();
        assert!(
            report.gone.iter().any(|d| d.rule_id == "retired-rule"),
            "the retired rule should be gone: {:?}",
            report.gone
        );
        drop(dir);
    }

    #[test]
    fn an_empty_window_is_an_empty_report_not_an_error() {
        let dir = db_path("empty");
        let db = dir.0.clone();
        crate::store::save(
            &db,
            &Snapshot {
                targets: "127.0.0.1".into(),
                complete: true,
                settings: crate::scan::Settings::default(),
                hosts: vec![],
                observations: vec![],
                notes: Default::default(),
                sent: vec![],
            },
        )
        .unwrap();
        let report = run(&db, crate::store::now() + 3600, 100).unwrap();
        assert!(report.scans.is_empty());
        assert!(report.is_quiet());
        assert!(report.notes.iter().any(|n| n.contains("no stored scan")));
    }
}
