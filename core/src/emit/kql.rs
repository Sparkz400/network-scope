// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! KQL rendering (PLAN.md W11).
//!
//! The query targets the operator's own shipper, where a Zeek `signatures.log` event becomes a
//! table row. Table and column names differ per deployment (Sentinel, Defender XDR, a custom
//! ingestion pipeline), so the query is written against the Zeek field names and says so in a
//! comment instead of pretending one schema fits every sensor.
use super::{Emission, NameTarget, escape_for, probe_name};

/// The KQL query for one emission.
pub fn query(emission: &Emission) -> String {
    let name = super::sigma::signature_name(emission);
    let mut out = String::new();
    // The comment carries the flattened name (one line: no newline can start a new query line).
    out.push_str(&format!(
        "// Network Scope probe {} — adjust the table name to your shipper.\n",
        probe_name(&emission.probe)
    ));
    out.push_str("ZeekSignatures\n");
    // A KQL string is double-quoted: a quote inside is doubled.
    out.push_str(&format!(
        "| where sig_id == \"{}\"\n",
        escape_for(&name, NameTarget::Kql)
    ));
    if !emission.ports.is_empty() {
        let ports = emission
            .ports
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("| where id_resp_p in ({ports})\n"));
    }
    out.push_str("| project TimeGenerated, id_orig_h, id_resp_h, id_resp_p\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emit::Transport;

    #[test]
    fn a_query_filters_the_signature_and_ports() {
        let e = Emission {
            probe: "redis".into(),
            transport: Transport::Tcp,
            ports: vec![6379, 6380],
            payload: b"INFO".to_vec(),
            expects_reply: true,
        };
        let q = query(&e);
        assert!(q.contains("ZeekSignatures"), "{q}");
        assert!(q.contains("sig_id == \"Network Scope probe redis\""), "{q}");
        assert!(q.contains("id_resp_p in (6379, 6380)"), "{q}");
        assert!(q.contains("| project "), "{q}");
        // The schema caveat travels with the query, because it is the one thing that can make it
        // silently return nothing on another deployment.
        assert!(q.contains("adjust the table name"), "{q}");
    }

    #[test]
    fn a_portless_emission_has_no_port_filter() {
        let e = Emission {
            probe: "banner".into(),
            transport: Transport::Udp,
            ports: vec![],
            payload: vec![],
            expects_reply: true,
        };
        let q = query(&e);
        assert!(!q.contains("id_resp_p in"), "{q}");
        assert!(
            q.contains("sig_id == \"Network Scope probe banner\""),
            "{q}"
        );
    }
}
