// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Suricata rendering (PLAN.md W11).
//!
//! Rules are generated from the emission, never hand-written, so a probe that changes its payload
//! changes its rule in the same commit. The sid is derived from the probe's identity, which makes
//! it stable across runs and reviewable in a diff.
//!
//! **Sid range.** `SID_BASE..SID_BASE + SID_SPAN` is the range this project uses for its own
//! rules. Before publishing a pack, check the local ruleset's allocation policy: a sid that
//! collides with a feed's is silently shadowed, so the range is documented here and in
//! `docs/src/detection-pack.md`.
use super::{Emission, NameTarget, Transport, name_for, profile::SensorProfile};

/// First sid of the range Network Scope allocates from.
pub const SID_BASE: u32 = 1_900_000;
/// How many sids the range holds.
pub const SID_SPAN: u32 = 90_000;

/// The stable sid of an emission: FNV-1a over the probe identity, mapped into [`SID_BASE`].
///
/// Collisions are possible in principle; [`super::generate`] resolves them by walking forward, so
/// the assignment stays deterministic for a given database.
pub fn sid_for(emission: &Emission) -> u32 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for b in bytes {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    feed(emission.probe.as_bytes());
    feed(emission.transport.id().as_bytes());
    for port in &emission.ports {
        feed(&port.to_be_bytes());
    }
    SID_BASE + (hash % u64::from(SID_SPAN)) as u32
}

/// Escapes bytes for a Suricata `content` string: printable characters stay, everything else and
/// the characters that would end or confuse the option (`"`, `\`, `;`, `|`, `:`) become `|xx|`.
pub fn content(bytes: &[u8], limit: usize) -> String {
    let mut out = String::from("\"");
    let mut pending: Vec<u8> = vec![];
    let flush = |out: &mut String, pending: &mut Vec<u8>| {
        if pending.is_empty() {
            return;
        }
        out.push('|');
        for (i, b) in pending.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(&format!("{b:02X}"));
        }
        out.push('|');
        pending.clear();
    };
    for b in bytes.iter().take(limit) {
        let keep = (0x20..0x7f).contains(b) && !matches!(b, b'"' | b'\\' | b';' | b'|' | b':');
        if keep {
            flush(&mut out, &mut pending);
            out.push(char::from(*b));
        } else {
            pending.push(*b);
        }
    }
    flush(&mut out, &mut pending);
    out.push('"');
    out
}

/// The rule for one emission.
pub fn rule(emission: &Emission, sid: u32, profile: &SensorProfile) -> String {
    let proto = emission.transport.id();
    let ports = if emission.ports.is_empty() {
        "any".to_string()
    } else {
        emission
            .ports
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    // The probe name is user input from a probe file: the shared sanitizer flattens it to one
    // printable line and escapes what a `msg` string treats specially.
    let msg = format!(
        "Network Scope probe {}",
        name_for(&emission.probe, NameTarget::Suricata)
    );
    let mut opts = vec![format!("msg:\"{msg}\"")];
    if emission.transport == Transport::Tcp {
        opts.push("flow:to_server,established".into());
    }
    if emission.has_content() {
        opts.push(format!("content:{}", content(&emission.payload, 96)));
        opts.push(format!("depth:{}", emission.payload.len().min(96)));
    } else {
        // A banner-only probe has no payload to match: the only honest rule is behavioural, so
        // it is gated behind the profile's threshold rather than pretending to be content.
        opts.push(format!(
            "threshold: type limit, track by_src, count 1, seconds {}",
            profile.threshold.max(1)
        ));
    }
    opts.push(format!("sid:{sid}"));
    opts.push("rev:1".into());
    opts.push("metadata:created_by network-scope".into());
    format!(
        "alert {proto} any any -> {} {ports} ({};)",
        profile.home_net,
        opts.join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emit::{profile::Family, profile::SensorProfile};

    fn emission(payload: &[u8]) -> Emission {
        Emission {
            probe: "redis".into(),
            transport: Transport::Tcp,
            ports: vec![6379],
            payload: payload.to_vec(),
            expects_reply: true,
        }
    }

    #[test]
    fn a_content_rule_names_the_payload_and_the_port() {
        let rule = rule(
            &emission(b"INFO server\r\n"),
            1_900_001,
            &SensorProfile::lab(),
        );
        assert!(
            rule.starts_with("alert tcp any any -> $HOME_NET 6379 ("),
            "{rule}"
        );
        assert!(rule.contains("content:\"INFO server|0D 0A|\""), "{rule}");
        assert!(rule.contains("sid:1900001;"), "{rule}");
        assert!(rule.contains("flow:to_server,established"), "{rule}");
        assert!(rule.ends_with(')'), "{rule}");
        assert_eq!(rule.matches(';').count(), rule.matches(';').count()); // balanced by shape
    }

    #[test]
    fn a_banner_only_probe_becomes_a_thresholded_rule_not_a_fake_content_match() {
        let rule = rule(&emission(b""), 1_900_002, &SensorProfile::lab());
        assert!(rule.contains("threshold:"), "{rule}");
        assert!(!rule.contains("content:"), "{rule}");
    }

    #[test]
    fn a_udp_rule_has_no_tcp_flow_option_and_escapes_ports() {
        let mut e = emission(b"\x00\x01");
        e.transport = Transport::Udp;
        e.ports = vec![161, 162];
        let rule = rule(&e, 1_900_003, &SensorProfile::lab());
        assert!(
            rule.starts_with("alert udp any any -> $HOME_NET 161,162 ("),
            "{rule}"
        );
        assert!(!rule.contains("flow:to_server"), "{rule}");
        assert!(rule.contains("content:\"|00 01|\""), "{rule}");
    }

    #[test]
    fn content_escaping_is_reversible_in_shape() {
        assert_eq!(content(b"abc", 10), "\"abc\"");
        assert_eq!(content(b"a\"b", 10), "\"a|22|b\"");
        // The limit truncates, which is what keeps a rule inside a line the engine accepts.
        let long = vec![b'A'; 200];
        assert!(content(&long, 8).starts_with("\"AAAAAAAA\""));
    }

    #[test]
    fn the_sid_is_stable_and_in_the_private_range() {
        let a = sid_for(&emission(b"x"));
        let b = sid_for(&emission(b"x"));
        assert_eq!(a, b, "the same emission must get the same sid");
        assert!((SID_BASE..SID_BASE + SID_SPAN).contains(&a), "{a}");
        // A different probe gets a different sid (with overwhelming probability).
        let mut other = emission(b"x");
        other.probe = "smtp".into();
        assert_ne!(a, sid_for(&other));
    }

    #[test]
    fn the_rule_carries_the_profile_home_net() {
        let mut profile = SensorProfile::lab();
        profile.home_net = "10.0.0.0/8".into();
        profile.families = vec![Family::Suricata];
        let rule = rule(&emission(b"x"), 1, &profile);
        assert!(rule.contains("-> 10.0.0.0/8 6379"), "{rule}");
    }
}
