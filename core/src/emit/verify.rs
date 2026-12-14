// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Pack validation (PLAN.md W11): does a generated rule actually fire on a capture of the scan it
//! describes?
//!
//! This is the "oracle" half of the transducer. A pack is generated from declarations, and a
//! declaration can be wrong about the wire (a payload edited in `probes.json`, an option ordering
//! mistake). Running the pack against the `--record-wire` capture of the same scan turns a claim
//! into a measurement: which sids fired, which did not, and which fired that the pack did not
//! expect.
//!
//! It degrades exactly like `wirecap::plan` does without Npcap: when no engine is available the
//! result says so, the rules stay `verified: false`, and nothing pretends to be checked.
use super::Pack;
use std::path::{Path, PathBuf};

/// What happened when a pack was checked against a capture.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Verification {
    /// True only when an engine ran and its output was read.
    pub ran: bool,
    /// The engine that ran (or was looked for).
    pub engine: String,
    /// The capture used.
    pub capture: String,
    /// Sids in the pack.
    pub rules: usize,
    /// Sids that fired on the capture.
    pub fired: Vec<u32>,
    /// Sids that did not fire (the rule or the capture is wrong about the wire).
    pub missing: Vec<u32>,
    /// Sids that fired but are not in the pack.
    pub unexpected: Vec<u32>,
    /// Why the check did not run, or a note about how it ran.
    pub note: String,
}

impl Verification {
    /// True when the engine ran and every rule fired with nothing unexpected.
    pub fn is_clean(&self) -> bool {
        self.ran && self.missing.is_empty() && self.unexpected.is_empty()
    }
    /// One line for a report.
    pub fn summary(&self) -> String {
        if !self.ran {
            return format!("not verified: {}", self.note);
        }
        format!(
            "{} of {} rules fired, {} missing, {} unexpected ({})",
            self.fired.len(),
            self.rules,
            self.missing.len(),
            self.unexpected.len(),
            self.note
        )
    }
}

/// True when `engine` can be started. The command is only probed (`-V`), never pointed at a
/// capture.
pub fn available(engine: &str) -> bool {
    std::process::Command::new(engine)
        .arg("-V")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Runs `engine` (Suricata) over `capture` with the pack's rules and reports which sids fired.
///
/// The rules are written to a temporary directory that is removed afterwards; the capture is only
/// read. Nothing is sent: this is a file-level check of what was already recorded.
pub fn check(pack: &Pack, capture: &Path, engine: &str) -> Verification {
    let rules: Vec<u32> = pack
        .detections
        .iter()
        .filter(|d| d.family == super::profile::Family::Suricata)
        .map(|d| d.id)
        .collect();
    let base = Verification {
        ran: false,
        engine: engine.to_string(),
        capture: capture.display().to_string(),
        rules: rules.len(),
        fired: vec![],
        missing: vec![],
        unexpected: vec![],
        note: String::new(),
    };
    if !capture.is_file() {
        return Verification {
            note: format!("capture {} is not a file", capture.display()),
            ..base
        };
    }
    if !available(engine) {
        return Verification {
            note: format!("{engine} is not available; the pack stays unverified"),
            ..base
        };
    }
    let dir = std::env::temp_dir().join(format!(
        "network-scope-emit-{}-{:x}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos())
    ));
    if std::fs::create_dir_all(&dir).is_err() {
        return Verification {
            note: "could not create a temporary directory".into(),
            ..base
        };
    }
    let rules_path: PathBuf = dir.join("pack.rules");
    let mut text = String::new();
    for d in pack
        .detections
        .iter()
        .filter(|d| d.family == super::profile::Family::Suricata)
    {
        text.push_str(&d.body);
        text.push('\n');
    }
    if std::fs::write(&rules_path, text).is_err() {
        let _ = std::fs::remove_dir_all(&dir);
        return Verification {
            note: "could not write the rules file".into(),
            ..base
        };
    }
    let out_dir = dir.join("out");
    let _ = std::fs::create_dir_all(&out_dir);
    let output = std::process::Command::new(engine)
        .arg("-r")
        .arg(capture)
        .arg("-S")
        .arg(&rules_path)
        .arg("-l")
        .arg(&out_dir)
        .arg("-k")
        .arg("none")
        .output();
    let fired = match &output {
        Ok(o) if o.status.success() => parse_sids(&out_dir.join("eve.json")),
        Ok(o) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Verification {
                note: format!(
                    "{engine} exited with {}: {}",
                    o.status.code().unwrap_or(-1),
                    String::from_utf8_lossy(&o.stderr)
                        .lines()
                        .next()
                        .unwrap_or("no message")
                ),
                ..base
            };
        }
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Verification {
                note: format!("{engine} could not be started: {e}"),
                ..base
            };
        }
    };
    let _ = std::fs::remove_dir_all(&dir);
    let mut missing: Vec<u32> = rules
        .iter()
        .copied()
        .filter(|s| !fired.contains(s))
        .collect();
    let mut unexpected: Vec<u32> = fired
        .iter()
        .copied()
        .filter(|s| !rules.contains(s))
        .collect();
    missing.sort_unstable();
    unexpected.sort_unstable();
    Verification {
        ran: true,
        fired,
        missing,
        unexpected,
        note: "validated with Suricata on the recorded capture".into(),
        ..base
    }
}

/// The signature ids of the alert events in a Suricata `eve.json`.
fn parse_sids(path: &Path) -> Vec<u32> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return vec![];
    };
    let mut out = vec![];
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if value["event_type"] != "alert" {
            continue;
        }
        if let Some(sid) = value["alert"]["signature_id"].as_u64()
            && let Ok(sid) = u32::try_from(sid)
            && !out.contains(&sid)
        {
            out.push(sid);
        }
    }
    out.sort_unstable();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emit::{generate, profile::SensorProfile};

    fn pack() -> Pack {
        generate(&crate::service::ProbeDb::builtin(), &SensorProfile::lab())
    }

    #[test]
    fn a_missing_engine_degrades_to_unverified_and_says_so() {
        let dir = std::env::temp_dir().join(format!("ns-emit-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let capture = dir.join("scan.pcapng");
        std::fs::write(&capture, b"not really a capture").unwrap();
        let v = check(&pack(), &capture, "suricata-does-not-exist-here");
        assert!(!v.ran, "{v:?}");
        assert!(!v.is_clean());
        assert!(v.note.contains("not available"), "{}", v.note);
        assert!(v.summary().starts_with("not verified:"), "{}", v.summary());
        assert_eq!(v.rules, pack_rules());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn pack_rules() -> usize {
        pack()
            .detections
            .iter()
            .filter(|d| d.family == crate::emit::profile::Family::Suricata)
            .count()
    }

    #[test]
    fn a_missing_capture_is_reported_before_the_engine_is_looked_for() {
        let v = check(&pack(), Path::new("/no/such/capture.pcapng"), "suricata");
        assert!(!v.ran);
        assert!(v.note.contains("not a file"), "{}", v.note);
    }

    #[test]
    fn the_summary_of_a_clean_run_reads_as_measured() {
        let clean = Verification {
            ran: true,
            engine: "suricata".into(),
            capture: "x".into(),
            rules: 2,
            fired: vec![1, 2],
            missing: vec![],
            unexpected: vec![],
            note: "validated".into(),
        };
        assert!(clean.is_clean());
        assert!(clean.summary().contains("2 of 2 rules fired"));
    }
}
