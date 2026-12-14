// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Sigma rendering (PLAN.md W11).
//!
//! A Sigma rule describes a log event, not a frame. Network Scope's own probes are named events in
//! Zeek's `signatures.log` (the signature name the Zeek renderer emits), so the Sigma rule selects
//! that name. The alternative — matching ports in `conn.log` — is what every port scan produces and
//! would page on the first port sweep; it is not a probe's detection.
use super::Emission;

/// A deterministic UUID-shaped id derived from the emission, so a rule's identity is stable in a
/// diff and across runs (Sigma wants a UUID; we derive it instead of storing a random one).
pub fn stable_id(emission: &Emission) -> String {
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
    feed(&(emission.payload.len() as u64).to_le_bytes());
    let second = hash.rotate_left(17);
    format!(
        "{:08x}-{:04x}-4{:03x}-8{:03x}-{:012x}",
        (hash >> 32) as u32,
        (hash >> 16) as u16,
        (hash & 0xfff) as u16,
        (second & 0xfff) as u16,
        second & 0x0000_ffff_ffff_ffff
    )
}

/// The Sigma rule for one emission.
pub fn rule(emission: &Emission) -> String {
    let name = signature_name(emission);
    let ports = emission
        .ports
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut out = String::new();
    out.push_str(&format!("title: Network Scope probe {}\n", emission.probe));
    out.push_str(&format!("id: {}\n", stable_id(emission)));
    out.push_str("status: experimental\n");
    out.push_str("description: A Network Scope probe was observed by the sensor.\n");
    out.push_str(
        "references:\n  - https://sparkz400.github.io/network-scope/detection-pack.html\n",
    );
    out.push_str("author: Network Scope\n");
    out.push_str("logsource:\n  product: zeek\n  service: signatures\n");
    out.push_str("detection:\n  selection:\n");
    out.push_str(&format!("    sig_id: '{name}'\n"));
    if !ports.is_empty() {
        out.push_str(&format!("  port_filter:\n    id.resp_p: '{ports}'\n"));
        out.push_str("  condition: selection and port_filter\n");
    } else {
        out.push_str("  condition: selection\n");
    }
    out.push_str("fields:\n  - id.orig_h\n  - id.resp_h\n  - id.resp_p\n");
    out.push_str("falsepositives:\n");
    out.push_str("  - A sanctioned scan by another tool with the same signature name\n");
    out.push_str("level: low\n");
    out
}

/// The signature name the Zeek renderer uses, so the two families agree exactly.
pub fn signature_name(emission: &Emission) -> String {
    format!(
        "Network Scope probe {}",
        emission.probe.replace(['"', '\\'], "_")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emit::Transport;

    fn emission(ports: Vec<u16>, payload: &[u8]) -> Emission {
        Emission {
            probe: "redis".into(),
            transport: Transport::Tcp,
            ports,
            payload: payload.to_vec(),
            expects_reply: true,
        }
    }

    #[test]
    fn a_rule_selects_the_zeek_signature_and_the_port() {
        let rule = rule(&emission(vec![6379], b"INFO"));
        assert!(rule.contains("title: Network Scope probe redis"), "{rule}");
        assert!(rule.contains("service: signatures"), "{rule}");
        assert!(
            rule.contains("sig_id: 'Network Scope probe redis'"),
            "{rule}"
        );
        assert!(rule.contains("id.resp_p: '6379'"), "{rule}");
        assert!(
            rule.contains("condition: selection and port_filter"),
            "{rule}"
        );
        assert!(rule.contains("level: low"), "{rule}");
    }

    #[test]
    fn a_portless_emission_selects_only_the_signature() {
        let rule = rule(&emission(vec![], b""));
        assert!(!rule.contains("port_filter"), "{rule}");
        assert!(rule.contains("condition: selection\n"), "{rule}");
    }

    #[test]
    fn the_id_is_stable_and_uuid_shaped() {
        let a = stable_id(&emission(vec![6379], b"INFO"));
        let b = stable_id(&emission(vec![6379], b"INFO"));
        assert_eq!(a, b);
        assert_eq!(a.len(), 36, "{a}");
        assert_eq!(a.matches('-').count(), 4, "{a}");
        assert_eq!(&a[14..15], "4", "version nibble: {a}");
        assert_eq!(&a[19..20], "8", "variant nibble: {a}");
        assert_ne!(stable_id(&emission(vec![6379], b"INFO2")), a);
    }

    #[test]
    fn the_signature_name_matches_the_zeek_renderer() {
        let e = emission(vec![1], b"x");
        assert_eq!(signature_name(&e), "Network Scope probe redis");
        // The Zeek renderer emits the same string; a drift here would make the Sigma rule dead.
        assert!(crate::emit::zeek::signature(&e).contains(&signature_name(&e)));
    }
}
