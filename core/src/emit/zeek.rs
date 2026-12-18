// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Zeek rendering (PLAN.md W11).
//!
//! `conn.log` alone records every connection attempt, so a Zeek deployment sees the scanner's
//! ports and volumes without any custom script. What it does not give is the payload, so the
//! signature below is what turns "something connected to 6379" into "the Network Scope redis
//! probe ran".
use super::{Emission, NameTarget, name_for};

/// A Zeek signature declaration for one emission. A payload-less emission still gets a signature
/// (the port and protocol), because that is what the operator can actually match on.
pub fn signature(emission: &Emission) -> String {
    let proto = emission.transport.id();
    let ports = emission
        .ports
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    // User input from a probe file: one printable line, with what a Zeek quoted string treats
    // specially escaped.
    let name = name_for(&emission.probe, NameTarget::Zeek);
    let mut out = format!("signature \"Network Scope probe {name}\" {{\n");
    out.push_str(&format!("    ip-proto == {proto}\n"));
    if !ports.is_empty() {
        out.push_str(&format!("    dst-port == {ports}\n"));
    }
    if emission.has_content() {
        out.push_str(&format!(
            "    payload /{}/\n",
            payload_regex(&emission.payload, 64)
        ));
    }
    out.push_str("    event \"network_scope_probe\"\n}\n");
    out
}

/// Bytes as a Zeek payload regex: printable characters escaped, the rest as `\xNN`.
pub fn payload_regex(bytes: &[u8], limit: usize) -> String {
    let mut out = String::new();
    for b in bytes.iter().take(limit) {
        // Keep only bytes that cannot be read as regex syntax: everything else, including `.`
        // and `/`, is hex-escaped, because a Zeek payload regex is matched literally.
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b' ' => out.push(char::from(*b)),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emit::Transport;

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
    fn a_signature_names_the_protocol_ports_and_payload() {
        let sig = signature(&emission(b"INFO server\r\n"));
        assert!(
            sig.contains("signature \"Network Scope probe redis\""),
            "{sig}"
        );
        assert!(sig.contains("ip-proto == tcp"), "{sig}");
        assert!(sig.contains("dst-port == 6379"), "{sig}");
        assert!(sig.contains("payload /INFO server\\x0d\\x0a/"), "{sig}");
        assert!(sig.contains("event \"network_scope_probe\""), "{sig}");
        // Balanced braces: a malformed signature is rejected by Zeek at load time.
        assert_eq!(sig.matches('{').count(), 1);
        assert_eq!(sig.matches('}').count(), 1);
    }

    #[test]
    fn a_banner_only_emission_still_gets_a_signature() {
        let sig = signature(&emission(b""));
        assert!(!sig.contains("payload"), "{sig}");
        assert!(sig.contains("dst-port == 6379"), "{sig}");
    }

    #[test]
    fn the_regex_escapes_what_zeek_would_read_as_meta() {
        assert_eq!(payload_regex(b"a/b.c-d_e", 10), "a\\x2fb\\x2ec\\x2dd\\x5fe");
        assert_eq!(payload_regex(b"\x00\xff", 10), "\\x00\\xff");
        assert_eq!(payload_regex(b"\".*", 10), "\\x22\\x2e\\x2a");
    }
}
