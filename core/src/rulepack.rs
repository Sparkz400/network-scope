// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Rule packs for a backtest (PLAN.md W11): the rules, the feeds and the result in one file.
//!
//! A backtest is only convincing if the recipient can reproduce it. The result alone cannot answer
//! "would I get the same answer?" — that depends on which rules and which feeds were in use. A pack
//! carries the answer with the result:
//!
//! - the **provenance stamp** the engine already puts on scans (probe database, CVE rules,
//!   compliance data, KEV/EPSS, NVD, CSAF — each with its own digest, and a combined digest);
//! - the **rule source itself**, by digest and size, embedded at build time from `risk.rs`, so a
//!   rule edit is a different pack even when the provenance stamp happens to agree;
//! - the **backtest result** the pack was made for.
//!
//! [`verify`] compares a pack against the rules in use now and names every difference, so "re-run
//! this and check" is a command, not a hope.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::provenance::Provenance;

/// The envelope kind, also the schema file name (`docs/schema/rulepack.v1.schema.json`).
pub const SCHEMA: &str = "network-scope/rulepack/v1";

/// The detection rules as `risk.rs` writes them, embedded so the digest travels with the pack.
const RULES_SOURCE: &str = include_str!("risk.rs");

/// The identity of the rule source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSource {
    pub sha256: String,
    pub bytes: usize,
}

impl RuleSource {
    pub fn current() -> Self {
        Self {
            sha256: crate::provenance::hash(RULES_SOURCE.as_bytes()),
            bytes: RULES_SOURCE.len(),
        }
    }
}

/// One rule pack.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pack {
    /// `network-scope/rulepack/v1`.
    pub schema: String,
    /// When the pack was written, Unix seconds.
    pub created: i64,
    /// The rules and feeds in use, as the engine stamps scans.
    pub provenance: Provenance,
    /// The rule source itself, by digest.
    pub rules_source: RuleSource,
    /// The backtest the pack was made for.
    pub backtest: crate::backtest::Report,
}

/// One difference between a pack and the rules in use now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Drift {
    /// `tool`, `rules`, `feeds` or `rules-source`.
    pub what: String,
    /// What the pack says (or that it had no entry).
    pub packed: String,
    /// What is in use now.
    pub now: String,
}

/// What [`verify`] found.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Verification {
    /// The pack and the current rules produce the same answer.
    pub reproducible: bool,
    /// The combined provenance digest of the pack.
    pub packed_digest: String,
    /// The combined provenance digest of the rules in use now.
    pub current_digest: String,
    /// Every difference, one entry each (empty when `reproducible`).
    pub drift: Vec<Drift>,
}

impl Verification {
    /// One line per difference, for a report.
    pub fn lines(&self) -> Vec<String> {
        self.drift
            .iter()
            .map(|d| format!("{}: {} -> {}", d.what, d.packed, d.now))
            .collect()
    }
}

/// A pack for `report`, stamped with the rules and feeds in use now.
pub fn create(report: crate::backtest::Report) -> Pack {
    Pack {
        schema: SCHEMA.into(),
        created: crate::store::now(),
        provenance: Provenance::current(&crate::scan::Settings::default()),
        rules_source: RuleSource::current(),
        backtest: report,
    }
}

/// Writes a pack as JSON. The file is the deliverable; a recipient needs nothing else to verify it.
pub fn write(pack: &Pack, path: &Path) -> Result<(), String> {
    let text = serde_json::to_string_pretty(pack).map_err(|e| e.to_string())?;
    std::fs::write(path, format!("{text}\n")).map_err(|e| format!("{}: {e}", path.display()))
}

/// Reads a pack. `Err` when the file is not JSON or does not name this pack schema.
pub fn read(path: &Path) -> Result<Pack, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let pack: Pack = serde_json::from_str(&text)
        .map_err(|e| format!("{}: not a rule pack ({e})", path.display()))?;
    if pack.schema != SCHEMA {
        return Err(format!(
            "{}: a {} file, not a {SCHEMA} pack",
            path.display(),
            pack.schema
        ));
    }
    Ok(pack)
}

/// Compares a pack with the rules in use now: the provenance stamp, the rule source, and the
/// engine version inside the stamp.
pub fn verify(pack: &Pack) -> Verification {
    let current = Provenance::current(&crate::scan::Settings::default());
    let mut drift: Vec<Drift> = Vec::new();
    let mut push = |what: &str, packed: String, now: String| {
        drift.push(Drift {
            what: what.to_string(),
            packed,
            now,
        });
    };
    if pack.provenance.tool != current.tool {
        push("tool", pack.provenance.tool.clone(), current.tool.clone());
    }
    // The stamp's own `combined` digest has to be the digest of the parts the pack carries. A pack
    // whose rules or feeds were edited after it was written (or whose `combined` was) would
    // otherwise compare a forged value with the rules in use and look reproducible.
    let recomputed = combined_of(&pack.provenance);
    if recomputed != pack.provenance.combined {
        push(
            "provenance combined (the pack's tool, rules and feeds do not recompute to it)",
            pack.provenance.combined.clone(),
            recomputed,
        );
    }
    for (what, a, b) in [
        ("rules", &pack.provenance.rules, &current.rules),
        ("feeds", &pack.provenance.feeds, &current.feeds),
    ] {
        let keys: BTreeMap<_, _> = a.keys().chain(b.keys()).map(|k| (k.clone(), ())).collect();
        for key in keys.keys() {
            match (a.get(key), b.get(key)) {
                (Some(x), Some(y)) if x != y => {
                    push(&format!("{what} {key}"), x.clone(), y.clone())
                }
                (Some(x), None) => push(&format!("{what} {key}"), x.clone(), "not in use".into()),
                (None, Some(y)) => push(&format!("{what} {key}"), "not in use".into(), y.clone()),
                _ => {}
            }
        }
    }
    let rules_now = RuleSource::current();
    if pack.rules_source != rules_now {
        push(
            "rules-source",
            pack.rules_source.sha256.clone(),
            rules_now.sha256.clone(),
        );
    }
    Verification {
        reproducible: drift.is_empty(),
        packed_digest: pack.provenance.combined.clone(),
        current_digest: current.combined.clone(),
        drift,
    }
}

/// The combined digest of a provenance stamp, computed from the stamp's own parts the way
/// [`crate::provenance::Provenance::with`] does: the tool line, then every rule and feed entry.
///
/// [`Provenance::with`] always stamps the running engine's version, so a pack that names another
/// version cannot be recomputed through it; this is the same format, applied to the pack's parts.
fn combined_of(provenance: &Provenance) -> String {
    let mut text = format!("{}\n", provenance.tool);
    for (key, value) in &provenance.rules {
        text.push_str(&format!("rules.{key}={value}\n"));
    }
    for (key, value) in &provenance.feeds {
        text.push_str(&format!("feeds.{key}={value}\n"));
    }
    crate::provenance::hash(text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("ns-rulepack-{name}-{nanos}.json"))
    }

    fn empty_report() -> crate::backtest::Report {
        crate::backtest::Report {
            scans: vec![],
            without_stored_findings: 0,
            new: vec![],
            gone: vec![],
            rules: vec![],
            hosts: 0,
            findings_now: 0,
            findings_then: 0,
            notes: vec![],
        }
    }

    #[test]
    fn a_pack_written_now_verifies_against_now() {
        let pack = create(empty_report());
        assert_eq!(pack.schema, SCHEMA);
        assert_eq!(pack.rules_source, RuleSource::current());
        let check = verify(&pack);
        assert!(check.reproducible, "{:?}", check.drift);
        assert!(check.drift.is_empty());
    }

    #[test]
    fn a_changed_rule_source_is_named_as_drift() {
        let mut pack = create(empty_report());
        pack.rules_source.sha256 = "sha256:0000".into();
        let check = verify(&pack);
        assert!(!check.reproducible);
        assert!(
            check
                .drift
                .iter()
                .any(|d| d.what == "rules-source" && d.now.starts_with("sha256:")),
            "{:?}",
            check.drift
        );
        assert_eq!(check.lines().len(), check.drift.len());
    }

    /// The pack's `combined` digest is recomputed from the parts the pack carries: a tampered
    /// value (or a tampered rule entry) is drift, not a pack that verifies.
    #[test]
    fn a_tampered_combined_digest_is_refused() {
        let pack = create(empty_report());
        // The untouched pack's stamp is internally consistent (also guards the format above).
        assert_eq!(combined_of(&pack.provenance), pack.provenance.combined);
        let mut tampered = pack.clone();
        tampered.provenance.combined =
            "sha256:0000000000000000000000000000000000000000000000000000000000000000".into();
        let check = verify(&tampered);
        assert!(!check.reproducible, "{check:?}");
        let drift = check
            .drift
            .iter()
            .find(|d| d.what.contains("combined"))
            .unwrap_or_else(|| panic!("no combined drift: {:?}", check.drift));
        assert!(
            drift.now.starts_with("sha256:") && drift.now != tampered.provenance.combined,
            "{drift:?}"
        );
        // The rules were edited after the stamp was computed: the parts no longer match it.
        let mut edited = pack.clone();
        edited
            .provenance
            .rules
            .insert("probes.json".into(), crate::provenance::hash(b"edited"));
        let check = verify(&edited);
        assert!(!check.reproducible, "{check:?}");
        assert!(
            check.drift.iter().any(|d| d.what.contains("combined")),
            "{:?}",
            check.drift
        );
    }

    #[test]
    fn a_pack_round_trips_through_a_file_and_a_foreign_file_is_refused() {
        let path = temp("round-trip");
        let pack = create(empty_report());
        write(&pack, &path).unwrap();
        let read_back = read(&path).unwrap();
        assert_eq!(read_back.schema, SCHEMA);
        assert_eq!(read_back.rules_source, pack.rules_source);
        assert!(verify(&read_back).reproducible);
        std::fs::remove_file(&path).unwrap();
        // A JSON file that is not a pack is refused by its schema field, not accepted silently.
        let foreign = temp("foreign");
        std::fs::write(&foreign, r#"{"schema": "network-scope/other/v1"}"#).unwrap();
        let err = read(&foreign).unwrap_err();
        assert!(err.contains("not a"), "{err}");
        std::fs::remove_file(&foreign).unwrap();
    }
}
