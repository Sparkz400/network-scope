// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Detection debt (PLAN.md W11): what a pack does not cover, and why.
//!
//! Debt is computed per emission against a named profile. It is deliberately not a single
//! percentage: "80 % covered" is a number nobody can act on, while "the redis probe is covered by
//! no enabled family because only SPAN rules were requested" is a change to make.
use super::{Emission, Pack, profile::SensorProfile, profile::TlsVisibility};
use serde::{Deserialize, Serialize};

/// Why an emission has no detection artifact in the pack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gap {
    pub probe: String,
    pub transport: String,
    /// A short machine-readable reason, and a sentence for the report.
    pub reason: String,
    pub detail: String,
}

impl Gap {
    /// `produced` is whether the pack rendered any artifact for this emission (a family can be
    /// enabled and still have no renderer yet for the emission's shape).
    pub fn new(emission: &Emission, profile: &SensorProfile, produced: bool) -> Self {
        let (reason, detail) = if !produced && !profile.families.is_empty() {
            (
                "renderer-missing".to_string(),
                "the enabled families have no renderer for this emission".to_string(),
            )
        } else if profile.families.is_empty() {
            (
                "no-family".to_string(),
                "the profile enables no detection family".to_string(),
            )
        } else if !profile.covers(emission) {
            (
                "family-blind".to_string(),
                format!(
                    "no enabled family observes this {} emission",
                    emission.transport.id()
                ),
            )
        } else if emission.has_content() && profile.tls_visibility == TlsVisibility::None {
            (
                "tls-invisible".to_string(),
                "the payload is inside TLS and the sensor sees only ciphertext".to_string(),
            )
        } else {
            (
                "unverified".to_string(),
                "a rule exists but no capture has proved it fires".to_string(),
            )
        };
        Self {
            probe: emission.probe.clone(),
            transport: emission.transport.id().to_string(),
            reason,
            detail,
        }
    }
}

/// The residual of a pack: what it emits, what it covers, and what it only claims.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Debt {
    /// Emissions in the pack's scope.
    pub emitted: usize,
    /// Emissions with at least one generated artifact.
    pub covered: usize,
    /// Artifacts not yet validated against a capture.
    pub unverified: usize,
    pub gaps: Vec<Gap>,
}

impl Debt {
    /// True when every emission is covered and every artifact is verified.
    pub fn is_clear(&self) -> bool {
        self.gaps.is_empty() && self.unverified == 0
    }
    /// One line for the report: counts plus the first gap, so a reader sees both the scale and a
    /// concrete example.
    pub fn summary(&self) -> String {
        let mut out = format!(
            "{} of {} emissions covered, {} unverified",
            self.covered, self.emitted, self.unverified
        );
        if let Some(first) = self.gaps.first() {
            out.push_str(&format!(
                "; first gap: {} {} ({})",
                first.transport, first.probe, first.detail
            ));
        }
        out
    }
}

/// Computes the debt of a generated pack.
pub fn of(pack: &Pack) -> Debt {
    Debt {
        emitted: pack.emitted,
        covered: pack.emitted.saturating_sub(pack.gaps.len()),
        unverified: pack.detections.iter().filter(|d| !d.verified).count(),
        gaps: pack.gaps.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emit::{Transport, generate, profile::Family, profile::SensorProfile};

    fn db() -> crate::service::ProbeDb {
        crate::service::ProbeDb::builtin()
    }

    #[test]
    fn a_lab_pack_still_reports_unverified_rules() {
        let pack = generate(&db(), &SensorProfile::lab());
        let debt = of(&pack);
        assert!(debt.covered > 0);
        assert_eq!(debt.unverified, pack.detections.len());
        assert!(
            !debt.is_clear(),
            "nothing is verified until a capture proves it"
        );
        assert!(debt.summary().contains("unverified"));
    }

    #[test]
    fn a_blind_profile_reports_every_emission_as_a_gap() {
        let mut profile = SensorProfile::span();
        profile.families.clear();
        profile.telemetry = false;
        let pack = generate(&db(), &profile);
        let debt = of(&pack);
        assert_eq!(debt.covered, 0);
        assert!(!debt.gaps.is_empty());
        assert!(
            debt.gaps.iter().all(|g| g.reason == "no-family"),
            "{:?}",
            debt.gaps
        );
    }

    #[test]
    fn a_gap_names_the_probe_and_the_reason() {
        let emission = Emission {
            probe: "redis".into(),
            transport: Transport::Tcp,
            ports: vec![6379],
            payload: b"INFO".to_vec(),
            expects_reply: true,
        };
        let mut profile = SensorProfile::span();
        profile.families = vec![Family::Sigma];
        profile.telemetry = false;
        let gap = Gap::new(&emission, &profile, true);
        assert_eq!(gap.probe, "redis");
        assert_eq!(gap.transport, "tcp");
        assert_eq!(gap.reason, "family-blind");
        assert!(gap.detail.contains("tcp"));
    }

    #[test]
    fn a_clear_debt_needs_no_gaps_and_no_unverified_artifacts() {
        let clear = Debt {
            emitted: 1,
            covered: 1,
            unverified: 0,
            gaps: vec![],
        };
        assert!(clear.is_clear());
        let mut not_clear = clear.clone();
        not_clear.unverified = 1;
        assert!(!not_clear.is_clear());
    }
}
