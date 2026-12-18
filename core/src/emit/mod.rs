// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The detection transducer (PLAN.md W11): every emission the scanner can make also produces the
//! detection artifact a defender would need to see it.
//!
//! The engine already holds three things that make this possible without any new traffic:
//!
//! - the **declaration** — a probe is data (`data/probes.json`: ports, payload, match rules),
//! - the **frames** — `--record-wire` writes the real pcapng,
//! - the **verdict** — Suricata can be pointed at that capture to check the rules really fire.
//!
//! This module is the middle step: it turns a declaration into an [`Emission`] (what leaves the
//! scanner, as data), and an [`Emission`] into rules for the sensor families in
//! [`Family`]. It sends nothing and reads nothing from the network.
//!
//! # What a pack claims, and what it does not
//!
//! A rule is only as true as the sensor profile it was compiled against: HOME_NET, the port
//! variables, the capture point and whether TLS contents are visible all change whether a rule
//! can fire. So a [`Pack`] carries the [`SensorProfile`] it was built for, and every
//! [`debt`](debt) figure is qualified by it. A rule that has not been validated against a capture
//! is reported as unverified; the tool never claims "undetectable", because that is an evasion
//! claim it cannot support.
use crate::service::{Probe, ProbeDb};
use serde::{Deserialize, Serialize};

pub mod debt;
pub mod kql;
pub mod profile;
pub mod sigma;
pub mod suricata;
pub mod verify;
pub mod zeek;

pub use debt::Debt;
pub use profile::{CapturePoint, Family, SensorProfile, TlsVisibility};

/// The longest probe name a rule carries. A probe file is user input: a name hundreds of
/// characters long would push the rule past what a sensor accepts, so it is cut here.
pub const NAME_MAX: usize = 96;

/// The syntax a renderer gives special meaning to inside an interpolated name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameTarget {
    /// A Suricata `msg:"..."`: the quote, the backslash and the option separator `;`.
    Suricata,
    /// A Zeek `signature "..."`: the quote and the backslash.
    Zeek,
    /// A YAML single-quoted scalar (Sigma `title`/`sig_id`): a single quote is doubled.
    Yaml,
    /// A KQL double-quoted string: a double quote is doubled.
    Kql,
}

/// A user-supplied probe name as one rule line: printable ASCII only (every other character,
/// including a line break, becomes a space), whitespace collapsed, trimmed and capped at
/// [`NAME_MAX`] characters.
///
/// A probe file is user input, and a name is interpolated into a rule: a line break would end the
/// rule and let the rest of the name be another rule (Suricata, Zeek) or another YAML key (Sigma).
pub fn probe_name(probe: &str) -> String {
    let mut flat = String::with_capacity(probe.len());
    for c in probe.chars() {
        if c.is_ascii() && (' '..='~').contains(&c) {
            flat.push(c);
        } else {
            flat.push(' ');
        }
    }
    let mut collapsed = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.len() > NAME_MAX {
        collapsed.truncate(NAME_MAX);
        collapsed = collapsed.trim_end().to_string();
    }
    collapsed
}

/// Escapes the characters `target` gives meaning to, without changing anything else. The input is
/// expected to be the output of [`probe_name`] (or a whole signature name built from it).
pub fn escape_for(text: &str, target: NameTarget) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match (target, c) {
            (NameTarget::Suricata, '"' | '\\' | ';') => {
                out.push('\\');
                out.push(c);
            }
            (NameTarget::Zeek, '"' | '\\') => {
                out.push('\\');
                out.push(c);
            }
            (NameTarget::Yaml, '\'') => out.push_str("''"),
            (NameTarget::Kql, '"') => out.push_str("\"\""),
            _ => out.push(c),
        }
    }
    out
}

/// A probe name ready to be interpolated into `target`: [`probe_name`], then [`escape_for`].
pub fn name_for(probe: &str, target: NameTarget) -> String {
    escape_for(&probe_name(probe), target)
}

/// The transport an emission uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    pub const fn id(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// One thing the scanner can put on the wire, as data rather than as bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Emission {
    /// The probe name this came from (the same name the sent log and the dry run use).
    pub probe: String,
    pub transport: Transport,
    /// The ports the probe is sent to.
    pub ports: Vec<u16>,
    /// The payload; empty for a null (banner-only) probe.
    pub payload: Vec<u8>,
    /// True when the scanner expects a reply (every probe that is not a bare connection).
    pub expects_reply: bool,
}

impl Emission {
    /// True when the payload carries bytes a content rule can match.
    pub fn has_content(&self) -> bool {
        !self.payload.is_empty()
    }
}

/// Projects a probe declaration into its emission.
///
/// A probe with no ports is the null (banner-only) probe: it is sent to every open port, so its
/// emission carries an empty port list, which the renderers spell as "any".
pub fn project(probe: &Probe, transport: Transport) -> Option<Emission> {
    let mut ports = probe.ports.clone();
    ports.sort_unstable();
    ports.dedup();
    Some(Emission {
        probe: probe.name.clone(),
        transport,
        ports,
        payload: probe.payload.clone(),
        expects_reply: true,
    })
}

/// Every emission the built-in probe database can make, sorted by probe name and transport.
pub fn project_db(db: &ProbeDb) -> Vec<Emission> {
    let mut out = vec![];
    for p in &db.probes {
        if let Some(e) = project(p, Transport::Tcp) {
            out.push(e);
        }
    }
    for p in &db.udp {
        if let Some(e) = project(p, Transport::Udp) {
            out.push(e);
        }
    }
    out.sort_by(|a, b| {
        (a.probe.as_str(), a.transport.id()).cmp(&(b.probe.as_str(), b.transport.id()))
    });
    out
}

/// One generated detection artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    pub family: Family,
    /// The rule text. For Sigma and KQL this targets the scanner's own telemetry, not the wire.
    pub body: String,
    /// The probe the rule describes.
    pub probe: String,
    /// The sid (Suricata) or rule id; unique within a pack.
    pub id: u32,
    /// True when the rule has been run against a capture that proves it fires. A generated rule
    /// starts unverified and only the `emit_roundtrip` validation can flip it.
    pub verified: bool,
}

/// A generated pack: the rules plus the profile they are true for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pack {
    pub profile: SensorProfile,
    /// How many emissions were in scope.
    pub emitted: usize,
    pub detections: Vec<Detection>,
    /// Emissions that produced no rule, with the reason.
    pub gaps: Vec<debt::Gap>,
    /// The pack's own digest over the rules and the profile, so a report can cite it.
    pub digest: String,
    /// The result of checking the pack against a capture, when that was asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<verify::Verification>,
}

/// Generates the pack for `profile`. Rules are deterministic: the same probe database and profile
/// always produce the same sids and the same digest.
pub fn generate(db: &ProbeDb, profile: &SensorProfile) -> Pack {
    let emissions = project_db(db);
    let mut detections = vec![];
    let mut gaps = vec![];
    let mut used = std::collections::BTreeSet::new();
    for emission in &emissions {
        let mut produced = false;
        if profile.families.contains(&Family::Suricata) {
            let mut sid = suricata::sid_for(emission);
            // Resolve the (rare) collision deterministically by walking forward.
            while !used.insert(sid) {
                sid = sid.checked_add(1).unwrap_or(suricata::SID_BASE);
            }
            detections.push(Detection {
                family: Family::Suricata,
                body: suricata::rule(emission, sid, profile),
                probe: emission.probe.clone(),
                id: sid,
                verified: false,
            });
            produced = true;
        }
        if profile.families.contains(&Family::Zeek) {
            detections.push(Detection {
                family: Family::Zeek,
                body: zeek::signature(emission),
                probe: emission.probe.clone(),
                id: 0,
                verified: false,
            });
            produced = true;
        }
        // The shipper families describe the same event as it arrives in the operator's SIEM.
        if profile.families.contains(&Family::Sigma) {
            detections.push(Detection {
                family: Family::Sigma,
                body: sigma::rule(emission),
                probe: emission.probe.clone(),
                id: 0,
                verified: false,
            });
            produced = true;
        }
        if profile.families.contains(&Family::Kql) {
            detections.push(Detection {
                family: Family::Kql,
                body: kql::query(emission),
                probe: emission.probe.clone(),
                id: 0,
                verified: false,
            });
            produced = true;
        }
        if !produced || !profile.covers(emission) {
            gaps.push(debt::Gap::new(emission, profile, produced));
        }
    }
    let digest = digest_of(&detections, profile, &gaps);
    Pack {
        profile: profile.clone(),
        emitted: emissions.len(),
        detections,
        gaps,
        digest,
        verification: None,
    }
}

/// Recomputes the digest after a pack changes (a verification flips rules to verified).
pub fn reseal(pack: &mut Pack) {
    pack.digest = digest_of(&pack.detections, &pack.profile, &pack.gaps);
}

/// SHA-256 over the whole profile, every rule and every gap, in pack order: the digest a report
/// cites must change when anything the pack claims changes, including the sensor it was compiled
/// for (`tls_visibility` decides whether a content rule can fire at all) and what it does not
/// cover (a gap is a claim about the sensor too).
fn digest_of(detections: &[Detection], profile: &SensorProfile, gaps: &[debt::Gap]) -> String {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"network-scope/emit/v2");
    section(&mut buf, profile.name.as_bytes());
    section(&mut buf, profile.home_net.as_bytes());
    buf.push(u8::from(profile.port_vars));
    section(&mut buf, profile.capture_point.id().as_bytes());
    section(&mut buf, profile.tls_visibility.id().as_bytes());
    buf.push(u8::from(profile.telemetry));
    buf.extend_from_slice(&profile.threshold.to_le_bytes());
    buf.extend_from_slice(&(profile.families.len() as u32).to_le_bytes());
    for family in &profile.families {
        section(&mut buf, family.id().as_bytes());
    }
    buf.extend_from_slice(&(detections.len() as u32).to_le_bytes());
    for d in detections {
        section(&mut buf, d.family.id().as_bytes());
        buf.extend_from_slice(&d.id.to_le_bytes());
        buf.push(u8::from(d.verified));
        section(&mut buf, d.body.as_bytes());
    }
    buf.extend_from_slice(&(gaps.len() as u32).to_le_bytes());
    for gap in gaps {
        section(&mut buf, gap.probe.as_bytes());
        section(&mut buf, gap.transport.as_bytes());
        section(&mut buf, gap.reason.as_bytes());
        section(&mut buf, gap.detail.as_bytes());
    }
    let digest = ring::digest::digest(&ring::digest::SHA256, &buf);
    let mut hex = String::with_capacity(64);
    for b in digest.as_ref() {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// One length-prefixed field, so two different packs cannot hash the same concatenation of text.
fn section(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> ProbeDb {
        ProbeDb::builtin()
    }

    #[test]
    fn every_builtin_probe_projects_an_emission() {
        let emissions = project_db(&db());
        assert!(!emissions.is_empty());
        // Sorted and deduplicated per probe.
        let mut last: Option<(&str, &str)> = None;
        for e in &emissions {
            // An empty port list is the null probe, sent to every open port.
            let key = (e.probe.as_str(), e.transport.id());
            if let Some(prev) = last {
                assert!(prev <= key, "{prev:?} then {key:?} is not sorted");
            }
            last = Some(key);
        }
        // The probe database has a null probe: its emission has no payload.
        assert!(
            emissions.iter().any(|e| !e.has_content()),
            "expected at least one banner-only probe"
        );
        assert!(
            emissions.iter().any(|e| e.has_content()),
            "expected at least one payload probe"
        );
    }

    #[test]
    fn a_probe_with_no_ports_is_the_null_probe_and_means_any_port() {
        let probe = Probe {
            name: "banner".into(),
            ports: vec![],
            payload: vec![],
            wait: std::time::Duration::ZERO,
            rules: vec![],
        };
        let e = project(&probe, Transport::Tcp).expect("the null probe is an emission");
        assert!(e.ports.is_empty(), "an empty port list means any open port");
        assert!(!e.has_content());
    }

    #[test]
    fn a_pack_is_deterministic_and_every_sid_is_unique() {
        let db = db();
        let profile = SensorProfile::lab();
        let a = generate(&db, &profile);
        let b = generate(&db, &profile);
        assert_eq!(a, b, "the same input must produce the same pack");
        let mut seen = std::collections::BTreeSet::new();
        for d in a.detections.iter().filter(|d| d.family == Family::Suricata) {
            assert!(seen.insert(d.id), "duplicate sid {}", d.id);
            assert!(d.id >= suricata::SID_BASE, "sid {} outside the range", d.id);
        }
        assert_eq!(a.digest.len(), 64);
        assert!(!a.gaps.is_empty() || !a.detections.is_empty());
    }

    #[test]
    fn a_profile_without_families_produces_only_gaps() {
        let mut profile = SensorProfile::lab();
        profile.families.clear();
        let pack = generate(&db(), &profile);
        assert!(pack.detections.is_empty());
        assert!(!pack.gaps.is_empty());
        for gap in &pack.gaps {
            assert!(!gap.reason.is_empty(), "{gap:?}");
        }
    }

    #[test]
    fn the_pack_digest_changes_when_a_rule_changes() {
        let db = db();
        let profile = SensorProfile::lab();
        let mut a = generate(&db, &profile);
        let digest = a.digest.clone();
        if let Some(first) = a.detections.first_mut() {
            first.body.push(' ');
        }
        let changed = digest_of(&a.detections, &profile, &a.gaps);
        assert_ne!(digest, changed);
    }

    /// The digest covers the whole profile, so a pack compiled for a sensor that cannot see TLS
    /// contents is a different pack from one compiled for a sensor that can.
    #[test]
    fn the_pack_digest_covers_the_sensor_profile_and_the_gaps() {
        let db = db();
        let base = SensorProfile::lab();
        let pack = generate(&db, &base);
        let mut other = base.clone();
        other.tls_visibility = TlsVisibility::None;
        let recompiled = generate(&db, &other);
        assert_ne!(
            pack.digest, recompiled.digest,
            "the digest must cover tls_visibility"
        );
        // Any other profile field changes it too: the pack is only true for its profile.
        let mutators: [fn(&mut SensorProfile); 7] = [
            |p| p.name = "other".into(),
            |p| p.home_net = "10.0.0.0/8".into(),
            |p| p.port_vars = false,
            |p| p.capture_point = CapturePoint::Span,
            |p| p.threshold += 1,
            |p| p.telemetry = false,
            |p| p.families = vec![Family::Suricata],
        ];
        for mutate in mutators {
            let mut changed = base.clone();
            mutate(&mut changed);
            assert_ne!(
                pack.digest,
                generate(&db, &changed).digest,
                "the digest ignores a profile field"
            );
        }
        // The gaps are in the digest too: the same rules with a different debt are another pack.
        let mut gap_changed = pack.clone();
        if let Some(gap) = gap_changed.gaps.first_mut() {
            gap.reason.push_str("-x");
            reseal(&mut gap_changed);
            assert_ne!(
                pack.digest, gap_changed.digest,
                "the digest ignores the gaps"
            );
        }
    }

    #[test]
    fn a_probe_name_is_flattened_collapsed_and_capped() {
        assert_eq!(probe_name("it's\nX: y"), "it's X: y");
        assert_eq!(probe_name("a\t\tb   c"), "a b c");
        assert_eq!(probe_name("  redis  "), "redis");
        // Non-ASCII is not printable ASCII: it becomes a space instead of travelling into a rule.
        assert_eq!(probe_name("café"), "caf");
        assert_eq!(probe_name("a\u{7f}b"), "a b");
        let long = "A".repeat(NAME_MAX + 40);
        assert_eq!(probe_name(&long).len(), NAME_MAX);
        // Escaping is target-correct.
        assert_eq!(
            escape_for("a\"b\\c;d", NameTarget::Suricata),
            "a\\\"b\\\\c\\;d"
        );
        assert_eq!(escape_for("a\"b\\c;d", NameTarget::Zeek), "a\\\"b\\\\c;d");
        assert_eq!(escape_for("it's", NameTarget::Yaml), "it''s");
        assert_eq!(escape_for("say \"hi\"", NameTarget::Kql), "say \"\"hi\"\"");
        assert_eq!(
            name_for("it's\nX: y", NameTarget::Yaml),
            "it''s X: y",
            "the shared sanitizer is what every renderer interpolates"
        );
    }

    /// A probe name from a user probe file is interpolated into every family: it must stay inside
    /// one line of each rule, and the Sigma title must quote it as YAML.
    #[test]
    fn a_hostile_probe_name_stays_on_one_rule_line() {
        let emission = Emission {
            probe: "it's\nX: y".into(),
            transport: Transport::Tcp,
            ports: vec![389, 3268],
            payload: b"x".to_vec(),
            expects_reply: true,
        };
        let profile = SensorProfile::lab();
        let suricata = suricata::rule(&emission, 1_900_001, &profile);
        assert_eq!(suricata.lines().count(), 1, "{suricata}");
        assert!(
            suricata.contains("msg:\"Network Scope probe it's X: y\""),
            "{suricata}"
        );
        let zeek = zeek::signature(&emission);
        assert!(
            zeek.contains("signature \"Network Scope probe it's X: y\""),
            "{zeek}"
        );
        let sigma = sigma::rule(&emission);
        assert!(
            sigma.contains("title: 'Network Scope probe it''s X: y'"),
            "{sigma}"
        );
        assert!(
            sigma.contains("sig_id: 'Network Scope probe it''s X: y'"),
            "{sigma}"
        );
        // No line of the YAML is the injected `X: y` key.
        assert!(
            !sigma.lines().any(|l| l.trim_start().starts_with("X:")),
            "{sigma}"
        );
        let kql = kql::query(&emission);
        assert_eq!(kql.lines().count(), 5, "{kql}");
        assert!(
            kql.contains("// Network Scope probe it's X: y"),
            "the comment stays on its line: {kql}"
        );
        assert!(
            kql.contains("sig_id == \"Network Scope probe it's X: y\""),
            "{kql}"
        );
        // A quote and a backslash are escaped for Suricata and Zeek, and doubled for Sigma/KQL.
        let quoted = Emission {
            probe: "say \"hi\"; \\ bye".into(),
            ..emission.clone()
        };
        let suricata = suricata::rule(&quoted, 1_900_002, &profile);
        assert!(
            suricata.contains("msg:\"Network Scope probe say \\\"hi\\\"\\; \\\\ bye\""),
            "{suricata}"
        );
        assert_eq!(suricata.lines().count(), 1, "{suricata}");
        let zeek = zeek::signature(&quoted);
        assert!(
            zeek.contains("signature \"Network Scope probe say \\\"hi\\\"; \\\\ bye\""),
            "{zeek}"
        );
        let kql = kql::query(&quoted);
        assert!(
            kql.contains("sig_id == \"Network Scope probe say \"\"hi\"\"; \\ bye\""),
            "{kql}"
        );
    }
}
