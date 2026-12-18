// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The sensor a detection pack is compiled for (PLAN.md W11).
//!
//! A rule is only true relative to a deployment: HOME_NET, the port variables, where the sensor
//! sits and whether TLS contents are visible decide whether it can fire at all. The profile is
//! therefore an input to generation rather than a footnote, and every debt figure is qualified by
//! the profile it was computed against.
use super::Emission;
use serde::{Deserialize, Serialize};

/// A detection family the pack can be rendered into.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Family {
    /// Wire matching (`alert tcp ...`).
    Suricata,
    /// Flow and signature events (`conn.log`, `signatures.log`).
    Zeek,
    /// A Sigma rule over the *scanner's own* telemetry.
    Sigma,
    /// A KQL query over the scanner's own telemetry.
    Kql,
}

impl Family {
    pub const ALL: [Self; 4] = [Self::Suricata, Self::Zeek, Self::Sigma, Self::Kql];
    pub const fn id(self) -> &'static str {
        match self {
            Self::Suricata => "suricata",
            Self::Zeek => "zeek",
            Self::Sigma => "sigma",
            Self::Kql => "kql",
        }
    }
    /// True for a family that reads the wire, false for one that reads shipper telemetry.
    pub const fn wire(self) -> bool {
        matches!(self, Self::Suricata | Self::Zeek)
    }
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        Self::ALL.into_iter().find(|f| f.id() == text)
    }
}

/// Where the sensor sees the traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CapturePoint {
    /// In the path: sees everything, including both directions.
    Inline,
    /// On a mirror/SPAN port: sees what the mirror delivers, including drops under load.
    Span,
    /// On a tap: sees the wire but may miss local traffic that never crosses the tap.
    Tap,
}

impl CapturePoint {
    pub const fn id(self) -> &'static str {
        match self {
            Self::Inline => "inline",
            Self::Span => "span",
            Self::Tap => "tap",
        }
    }
}

/// How much of a TLS session the sensor can see.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsVisibility {
    /// TLS is terminated before the sensor (a proxy or a sidecar), so plaintext is visible.
    Full,
    /// Only the handshake and metadata (JA3, SNI, certificate) are visible.
    Metadata,
    /// The sensor sees encrypted records and nothing else.
    None,
}

impl TlsVisibility {
    pub const fn id(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Metadata => "metadata",
            Self::None => "none",
        }
    }
}

/// The deployment a pack is compiled for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SensorProfile {
    /// A human name, used in reports and in the pack's metadata.
    pub name: String,
    /// The value used for `$HOME_NET` in generated rules.
    pub home_net: String,
    /// Whether the sensor defines port variables (so rules can use `$HTTP_PORTS` style groups).
    pub port_vars: bool,
    pub capture_point: CapturePoint,
    pub tls_visibility: TlsVisibility,
    /// Which families to render.
    pub families: Vec<Family>,
    /// Whether the operator ships Network Scope's own logs to the SIEM (Sigma/KQL coverage).
    pub telemetry: bool,
    /// Connections per minute above which a behaviour rule is expected to fire.
    pub threshold: u32,
}

impl Default for SensorProfile {
    fn default() -> Self {
        Self::lab()
    }
}

impl SensorProfile {
    /// A lab or a greenfield deployment: every family, full visibility, generous thresholds.
    pub fn lab() -> Self {
        Self {
            name: "lab".into(),
            home_net: "$HOME_NET".into(),
            port_vars: true,
            capture_point: CapturePoint::Inline,
            tls_visibility: TlsVisibility::Full,
            families: Family::ALL.to_vec(),
            telemetry: true,
            threshold: 60,
        }
    }
    /// A production SPAN with TLS left alone: wire rules only, handshake metadata visible.
    pub fn span() -> Self {
        Self {
            name: "span".into(),
            home_net: "$HOME_NET".into(),
            port_vars: true,
            capture_point: CapturePoint::Span,
            tls_visibility: TlsVisibility::Metadata,
            families: vec![Family::Suricata, Family::Zeek],
            telemetry: false,
            threshold: 120,
        }
    }
    /// True when at least one configured family could observe this emission.
    ///
    /// This is the honest half of "detection debt": a payload probe is covered by a wire family
    /// only when that family is enabled; shipper families cover it only when the operator
    /// actually ships the scanner's logs. TLS visibility never grants coverage: it only *narrows*
    /// it (a payload inside TLS is invisible to a sensor that sees only ciphertext, which
    /// [`super::debt`] reports as a gap), so full visibility without a family covers nothing.
    pub fn covers(&self, _emission: &Emission) -> bool {
        let wire = self.families.iter().any(|f| f.wire());
        let shipper = self.telemetry
            && self
                .families
                .iter()
                .any(|f| matches!(f, Family::Sigma | Family::Kql));
        wire || shipper
    }
    /// A one-line description of the profile for reports and the CLI.
    pub fn describe(&self) -> String {
        format!(
            "{} ({}; capture {}; TLS {}; families {}; telemetry {})",
            self.name,
            self.home_net,
            self.capture_point.id(),
            self.tls_visibility.id(),
            if self.families.is_empty() {
                "none".to_string()
            } else {
                self.families
                    .iter()
                    .map(|f| f.id())
                    .collect::<Vec<_>>()
                    .join(",")
            },
            if self.telemetry { "on" } else { "off" }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn family_and_enum_ids_round_trip() {
        for f in Family::ALL {
            assert_eq!(Family::parse(f.id()), Some(f));
        }
        assert_eq!(Family::parse("nope"), None);
        assert!(Family::Suricata.wire() && !Family::Sigma.wire());
    }

    #[test]
    fn the_lab_profile_covers_everything_it_renders() {
        let profile = SensorProfile::lab();
        assert!(profile.families.len() == Family::ALL.len());
        assert_eq!(profile.capture_point, CapturePoint::Inline);
        let emission = Emission {
            probe: "redis".into(),
            transport: crate::emit::Transport::Tcp,
            ports: vec![6379],
            payload: b"INFO server\r\n".to_vec(),
            expects_reply: true,
        };
        assert!(profile.covers(&emission));
        assert!(profile.describe().contains("lab"));
    }

    #[test]
    fn a_profile_with_no_family_covers_nothing() {
        let mut profile = SensorProfile::span();
        profile.families.clear();
        profile.telemetry = false;
        let emission = Emission {
            probe: "x".into(),
            transport: crate::emit::Transport::Tcp,
            ports: vec![80],
            payload: b"GET / HTTP/1.0\r\n\r\n".to_vec(),
            expects_reply: true,
        };
        assert!(!profile.covers(&emission));
    }

    /// TLS visibility is not coverage: a sensor with no wire family and no shipper sees nothing,
    /// however completely it could see a decrypted payload.
    #[test]
    fn full_tls_visibility_does_not_grant_coverage_on_its_own() {
        let emission = Emission {
            probe: "redis".into(),
            transport: crate::emit::Transport::Tcp,
            ports: vec![6379],
            payload: b"INFO server\r\n".to_vec(),
            expects_reply: true,
        };
        let mut profile = SensorProfile::lab();
        profile.families.clear();
        profile.telemetry = false;
        profile.tls_visibility = TlsVisibility::Full;
        assert!(!profile.covers(&emission), "visibility is not detection");
        // A wire family covers it again; visibility only decides whether it can see the payload.
        profile.families = vec![Family::Suricata];
        assert!(profile.covers(&emission));
        profile.tls_visibility = TlsVisibility::None;
        assert!(profile.covers(&emission), "the family still sees the flow");
        // A shipper covers it only when the logs are actually shipped.
        profile.families = vec![Family::Sigma];
        profile.telemetry = false;
        assert!(!profile.covers(&emission));
        profile.telemetry = true;
        assert!(profile.covers(&emission));
    }

    #[test]
    fn the_profile_round_trips_through_json() {
        let profile = SensorProfile::span();
        let json = serde_json::to_string(&profile).unwrap();
        let back: SensorProfile = serde_json::from_str(&json).unwrap();
        assert_eq!(back, profile);
        // An empty object is a lab profile, so a stored pack without one still loads.
        let legacy: SensorProfile = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy, SensorProfile::lab());
    }
}
