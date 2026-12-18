// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! `--dry-run` (ROADMAP H53): print what a command would send, per host, and send nothing.
//!
//! The plan comes from the engine (`plan::scan`, `plan::trace`, `plan::dcp`), which is built from
//! the same conditions and allow-lists the senders use. A dry run never reaches the scheduler: no
//! socket is opened, no capture driver is loaded, nothing is saved, and the scope guard only
//! reports what it would have asked.
use crate::{
    plan, scan,
    scope::{self, Addresses},
    ui::{guard, output},
};
use serde_json::json;
use std::collections::BTreeMap;

/// Commands that accept `--dry-run` wholesale: the ones that can send something. `service
/// install`, `history prune`, `vault close` and `web mutate` accept it for their own step; see
/// `ui::dry_run_allowed`.
pub(super) const COMMANDS: [&str; 6] = ["scan", "monitor", "trace", "dcp", "wol", "ot-read"];

pub(super) fn requested(opts: &BTreeMap<String, String>) -> bool {
    opts.contains_key("dry-run")
}

/// What the scope guard would do with these addresses, as text and as JSON.
fn scope_verdict<'a>(
    opts: &BTreeMap<String, String>,
    addresses: impl Into<Addresses<'a>>,
) -> Result<(String, serde_json::Value), String> {
    let declared = guard::declared(opts)?;
    let a = scope::assess(addresses, declared.as_ref());
    let needs = a.needs_confirmation(guard::consent(opts));
    let text = if needs {
        format!(
            "Scope guard: a real run would ask for confirmation (or refuse without --yes-public / --allow-out-of-scope). {}",
            a.describe()
        )
    } else {
        "Scope guard: the targets are private or in scope; a real run would not ask.".to_string()
    };
    let json = json!({
        "would_need_confirmation": needs,
        "public": a.public,
        "out_of_scope": a.out_of_scope,
        "scope_declared": a.scope_declared,
        "description": a.describe(),
    });
    Ok((text, json))
}

fn wants_json(opts: &BTreeMap<String, String>) -> bool {
    opts.get("format").is_some_and(|f| f == "json")
}

/// The plan of `scan` / `monitor` for these targets.
pub(super) fn scan_plan(
    opts: &BTreeMap<String, String>,
    command: &str,
    targets: &scan::Targets,
    ports: &[u16],
    s: &scan::Settings,
) -> Result<(), String> {
    let db = if s.services || s.udp {
        Some(crate::service::ProbeDb::load(&s.probe_file)?)
    } else {
        None
    };
    let mut groups = plan::scan(targets.iter(), ports, s, db.as_ref());
    // A technique the policy refuses is not planned either: the dry run is the promise the scan
    // then keeps, so a packet the permit mint would refuse must not appear here.
    let effective = s.policy.resolve();
    for group in &mut groups {
        let mut refused: Vec<&'static str> = vec![];
        group.plan.packets.retain(|p| {
            // The port scan, the service-identification connection and the neighbour lookup are the
            // transport that finds the open ports every selected detector needs; `--only tls`
            // narrows the detectors, it does not mean "scan nothing".
            let transport = matches!(
                p.kind,
                crate::sendlog::PacketKind::NeighborLookup
                    | crate::sendlog::PacketKind::TcpConnect
                    | crate::sendlog::PacketKind::TcpSyn
            );
            if transport {
                return true;
            }
            let technique = crate::policy::Technique::of_packet(p.kind);
            match effective.allows(technique) {
                Ok(()) => true,
                Err(_) => {
                    refused.push(technique.id());
                    false
                }
            }
        });
        refused.sort_unstable();
        refused.dedup();
        if !refused.is_empty() {
            group.plan.notes.push(format!(
                "{} is switched off by the policy and is not planned",
                refused.join(", ")
            ));
        }
    }
    let (verdict, verdict_json) = scope_verdict(opts, targets)?;
    let mut extras = (command == "monitor").then(|| {
        plan::monitor_extras(
            opts.contains_key("dhcp-discover"),
            opts.contains_key("interface"),
        )
    });
    // IPv6 discovery runs once per scan (once per cycle in `monitor`), not per host
    if let Some(v6) = plan::ipv6_discovery(s).filter(|_| matches!(command, "scan" | "monitor")) {
        match &mut extras {
            Some(e) => {
                e.packets.extend(v6.packets);
                e.notes.extend(v6.notes);
            }
            None => extras = Some(v6),
        }
    }
    if wants_json(opts) {
        let doc = json!({
            "dry_run": true,
            "command": command,
            "packets_sent": 0,
            "safe_mode": s.safe,
            "hosts": targets.count(),
            "scope": verdict_json,
            "route": s.route,
            "groups": groups,
            "per_cycle": extras,
        });
        return output(&crate::schema::object("dry-run", &doc)?, opts);
    }
    let mut text = plan::format_scan(&groups, s);
    // Every refusal is named: the plan says what a technique the policy switched off would have
    // done, so a quiet plan is never mistaken for "there is nothing to send".
    let refused: Vec<&str> = effective
        .explain()
        .into_iter()
        // The transport kinds run whatever the selection says, and a standalone technique is not
        // part of a scan's plan by definition: listing them would be noise, not a refusal.
        .filter(|(technique, _)| {
            !matches!(
                *technique,
                crate::policy::Technique::TcpConnect
                    | crate::policy::Technique::TcpSyn
                    | crate::policy::Technique::ArpLookup
            ) && !technique.standalone()
        })
        .filter_map(|(technique, verdict)| verdict.err().map(|_| technique.id()))
        .collect();
    if !refused.is_empty() {
        text.push_str(&format!(
            "\npolicy: not sent (refused by the current policy): {}",
            refused.join(", ")
        ));
    }
    if !s.route.is_empty() {
        // Say it before a packet leaves: every TCP connection will go through this chain.
        text.push_str(&format!(
            "\nroute: every TCP connection goes through {}",
            s.route
        ));
    }
    if let Some(extra) = extras {
        let when = if command == "monitor" {
            "per monitor cycle"
        } else {
            "once per scan"
        };
        for line in extra.lines() {
            text.push_str(&format!("\n{when}: {line}"));
        }
        if command == "monitor" {
            text.push_str("\neach monitor cycle repeats the scan above");
        }
    }
    text.push_str(&format!("\n\n{verdict}"));
    output(&text, opts)
}

/// The plan of `trace TARGET`.
pub(super) fn trace_plan(
    opts: &BTreeMap<String, String>,
    target: std::net::IpAddr,
    method: crate::trace::TraceMethod,
    port: Option<u16>,
    hops: u8,
) -> Result<(), String> {
    let p = plan::trace(target, method, port, hops);
    let (verdict, verdict_json) = scope_verdict(opts, &[target][..])?;
    if wants_json(opts) {
        let doc = json!({
            "dry_run": true,
            "command": "trace",
            "packets_sent": 0,
            "target": target.to_string(),
            "scope": verdict_json,
            "packets": p.packets,
            "notes": p.notes,
        });
        return output(&crate::schema::object("dry-run", &doc)?, opts);
    }
    let mut text = format!("DRY RUN: nothing was sent.\n\n{target}\n");
    for line in p.lines() {
        text.push_str(&format!("  {line}\n"));
    }
    text.push_str(&format!("\n{verdict}"));
    output(&text, opts)
}

/// The plan of `dcp`: one layer-2 frame, no IP addresses involved.
pub(super) fn dcp_plan(opts: &BTreeMap<String, String>) -> Result<(), String> {
    let p = plan::dcp();
    if wants_json(opts) {
        let doc = json!({
            "dry_run": true,
            "command": "dcp",
            "packets_sent": 0,
            "packets": p.packets,
            "notes": p.notes,
        });
        return output(&crate::schema::object("dry-run", &doc)?, opts);
    }
    let mut text = String::from("DRY RUN: nothing was sent.\n\n");
    for line in p.lines() {
        text.push_str(&format!("  {line}\n"));
    }
    text.push_str("\nThe capture itself only listens.");
    output(&text, opts)
}

/// The plan of `wol`: one UDP broadcast datagram, and only because the user asked for it.
pub(super) fn wol_plan(
    opts: &BTreeMap<String, String>,
    destination: std::net::Ipv4Addr,
) -> Result<(), String> {
    let p = plan::wol(destination);
    if wants_json(opts) {
        let doc = json!({
            "dry_run": true,
            "command": "wol",
            "packets_sent": 0,
            "packets": p.packets,
            "notes": p.notes,
        });
        return output(&crate::schema::object("dry-run", &doc)?, opts);
    }
    let mut text = String::from("DRY RUN: nothing was sent.\n\n");
    for line in p.lines() {
        text.push_str(&format!("  {line}\n"));
    }
    output(text.trim_end(), opts)
}

#[cfg(test)]
mod tests {
    use crate::ui::{run, testutil::args};

    /// Runs a command whose output goes to a file and returns what it wrote.
    fn run_to_file(list: &[&str]) -> (String, crate::ui::ExitCode) {
        let dir = std::env::temp_dir().join(format!(
            "ns-dry-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("out.txt");
        let none = dir.join("scope.txt");
        std::fs::write(&none, "127.0.0.0/8, 10.0.0.0/8, 192.168.0.0/16\n").unwrap();
        let db = dir.join("x.sqlite");
        let mut a: Vec<&str> = list.to_vec();
        a.extend([
            "--output",
            out.to_str().unwrap(),
            "--db",
            db.to_str().unwrap(),
            "--scope-file",
            none.to_str().unwrap(),
        ]);
        let status = run(&args(&a)).unwrap();
        let text = std::fs::read_to_string(&out).unwrap_or_default();
        assert!(
            !dir.join("x.sqlite").exists(),
            "a dry run saves nothing: {list:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
        (text, status)
    }

    #[test]
    fn scan_dry_run_lists_the_packets_per_host_and_exits_0() {
        let (text, status) = run_to_file(&[
            "scan",
            "192.168.77.0/30",
            "--dry-run",
            "--ports",
            "22,80,443,445,502",
            "--deep",
            "--ot",
            "--fast",
            "--udp-ports",
            "53,161,9100",
        ]);
        assert_eq!(status, crate::ui::ExitCode::Success);
        assert!(text.starts_with("DRY RUN: nothing was sent."), "{text}");
        assert!(
            text.contains("ipv4 2 host(s), 192.168.77.1 ... 192.168.77.2"),
            "{text}"
        );
        for want in [
            "icmp-echo",
            "tcp-connect",
            "tcp/22,80,443,445,502",
            "udp-probe",
            "dns/53",
            "snmp/161",
            "tls-client-hello",
            "http-request",
            "smb-negotiate",
            "ot-request",
            "Modbus/TCP: function 0x2B, MEI type 0x0E",
            "TLS 1.3 suite enumeration",
        ] {
            assert!(text.contains(want), "missing {want} in:\n{text}");
        }
        assert!(text.contains("private or in scope"), "{text}");
    }

    #[test]
    fn ipv6_discovery_dry_run_lists_the_multicast_echo_once_per_scan() {
        for safe in [true, false] {
            let mut a = vec![
                "scan",
                "192.168.77.1",
                "--dry-run",
                "--ports",
                "80",
                "--ipv6-discover",
            ];
            if !safe {
                a.push("--fast");
            }
            let (text, status) = run_to_file(&a);
            assert_eq!(status, crate::ui::ExitCode::Success);
            for want in [
                "once per scan:",
                "ipv6-echo",
                "echo request to ff02::1 (all nodes)",
                "hop limit 1",
                "send nothing",
            ] {
                assert!(text.contains(want), "missing {want} in:\n{text}");
            }
            assert_eq!(text.contains("also in Safe Mode"), safe, "{text}");
        }
        let (text, _) = run_to_file(&["scan", "192.168.77.1", "--dry-run", "--ports", "80"]);
        assert!(!text.contains("ipv6-echo"), "{text}");
        // the JSON carries it as the per-scan extras
        let (json, _) = run_to_file(&[
            "scan",
            "192.168.77.1",
            "--dry-run",
            "--ports",
            "80",
            "--ipv6-discover",
            "--format",
            "json",
        ]);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["per_cycle"]["packets"][0]["kind"], "ipv6-echo");
    }

    /// `monitor` takes `--ipv6-discover` too: its dry run lists the echo once per cycle.
    #[test]
    fn monitor_dry_run_lists_the_ipv6_echo_per_cycle() {
        let (text, status) = run_to_file(&[
            "monitor",
            "192.168.77.1",
            "--dry-run",
            "--ports",
            "80",
            "--ipv6-discover",
        ]);
        assert_eq!(status, crate::ui::ExitCode::Success);
        for want in [
            "per monitor cycle:",
            "ipv6-echo",
            "echo request to ff02::1 (all nodes)",
        ] {
            assert!(text.contains(want), "missing {want} in:\n{text}");
        }
        let (text, _) = run_to_file(&["monitor", "192.168.77.1", "--dry-run", "--ports", "80"]);
        assert!(!text.contains("ipv6-echo"), "{text}");
    }

    #[test]
    fn snmp_dry_run_lists_the_read_only_pdus_and_never_the_secret() {
        let (text, status) = run_to_file(&[
            "scan",
            "192.168.77.1",
            "--dry-run",
            "--ports",
            "80",
            "--snmp-community",
            "hunter2-community",
        ]);
        assert_eq!(status, crate::ui::ExitCode::Success);
        for want in [
            "snmp-request",
            "SNMPv2c: GetRequest (PDU 0xA0)",
            "SNMPv2c: GetNextRequest (PDU 0xA1)",
            "SNMPv2c: GetBulkRequest (PDU 0xA5)",
            "udp/161",
            "SNMP never sends a SetRequest",
        ] {
            assert!(text.contains(want), "missing {want} in:\n{text}");
        }
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!text.contains("0xA3"), "no SetRequest in the plan: {text}");
        // without the option there is no SNMP line at all
        let (text, _) = run_to_file(&["scan", "192.168.77.1", "--dry-run", "--ports", "80"]);
        assert!(!text.contains("snmp-request"), "{text}");
    }

    #[test]
    fn dry_run_json_and_the_scope_verdict_for_a_public_target() {
        // A public target would be refused by a real run; the dry run reports it and exits 0.
        let (text, status) = run_to_file(&[
            "scan",
            "8.8.8.8",
            "--dry-run",
            "--format",
            "json",
            "--ports",
            "53",
        ]);
        assert_eq!(status, crate::ui::ExitCode::Success);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["dry_run"], true);
        assert_eq!(v["packets_sent"], 0);
        assert_eq!(v["hosts"], 1);
        assert_eq!(v["scope"]["would_need_confirmation"], true);
        assert_eq!(v["groups"][0]["family"], "ipv4");
        assert!(v["groups"][0]["packets"].as_array().unwrap().len() >= 2);
    }

    #[test]
    fn trace_monitor_and_dcp_dry_runs() {
        let (text, status) =
            run_to_file(&["trace", "192.168.77.1", "--dry-run", "--max-hops", "8"]);
        assert_eq!(status, crate::ui::ExitCode::Success);
        assert!(
            text.contains("traceroute") && text.contains("TTL 1 to 8"),
            "{text}"
        );
        let (text, _) = run_to_file(&[
            "monitor",
            "192.168.77.5",
            "--dry-run",
            "--dhcp-discover",
            "--interval",
            "60",
        ]);
        assert!(
            text.contains("dhcp-discover") && text.contains("each monitor cycle repeats"),
            "{text}"
        );
        let (text, _) = run_to_file(&["dcp", "--dry-run"]);
        assert!(
            text.contains("dcp-identify") && text.contains("Identify All"),
            "{text}"
        );
        assert!(text.contains("01:0E:CF:00:00:00"));
    }

    #[test]
    fn tcp_traceroute_in_safe_mode_is_not_planned_as_tcp() {
        // The real command refuses TCP/UDP traceroute without --fast; the dry run does too.
        let dir = std::env::temp_dir().join(format!("ns-dry-trace-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let err = run(&args(&[
            "trace",
            "192.168.77.1",
            "--dry-run",
            "--trace-method",
            "tcp",
            "--trace-port",
            "443",
        ]))
        .unwrap_err();
        assert!(err.contains("--fast"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dry_run_is_rejected_by_commands_that_cannot_send() {
        for command in ["history", "export", "findings", "listen", "feeds"] {
            let err = run(&args(&[command, "1", "--dry-run"])).unwrap_err();
            assert!(err.contains("--dry-run"), "{command}: {err}");
        }
    }

    /// The proof that a dry run sends nothing: a real listener on loopback is named as the
    /// target of an everything-on scan, trace and DCP dry run, and never sees a connection or a
    /// datagram.
    #[test]
    fn a_dry_run_sends_nothing() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        tcp.set_nonblocking(true).unwrap();
        let tcp_port = tcp.local_addr().unwrap().port();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_nonblocking(true).unwrap();
        let udp_port = udp.local_addr().unwrap().port();
        let ports = tcp_port.to_string();
        let udp_ports = udp_port.to_string();
        for list in [
            vec![
                "scan",
                "127.0.0.1",
                "--dry-run",
                "--fast",
                "--deep",
                "--ot",
                "--trace",
                "--dns",
                "--syn",
                "--arp-sweep",
                "--ports",
                &ports,
                "--udp-ports",
                &udp_ports,
            ],
            vec!["trace", "127.0.0.1", "--dry-run", "--fast"],
            vec![
                "monitor",
                "127.0.0.1",
                "--dry-run",
                "--fast",
                "--dhcp-discover",
                "--ports",
                &ports,
            ],
            vec!["dcp", "--dry-run"],
            vec![
                "wol",
                "00:11:22:33:44:55",
                "--broadcast",
                "127.0.0.1",
                "--dry-run",
            ],
        ] {
            let (text, status) = run_to_file(&list);
            assert_eq!(status, crate::ui::ExitCode::Success, "{list:?}");
            assert!(text.contains("nothing was sent") || text.contains("\"packets_sent\": 0"));
        }
        // Give a stray connection time to arrive, then look.
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            matches!(tcp.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "the dry run connected to the target"
        );
        let mut buf = [0u8; 64];
        assert!(
            matches!(udp.recv_from(&mut buf), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "the dry run sent a datagram to the target"
        );
    }

    /// Structural half: the dry-run code reaches no sender.
    #[test]
    fn the_dry_run_module_has_no_way_to_send() {
        let code = include_str!("dryrun.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        for forbidden in [
            "start_stream",
            "scan::start(",
            "execute(",
            "TcpStream",
            "UdpSocket",
            "tokio::net",
            "Gate",
            "capture::",
            "store::save",
            "passive::start",
        ] {
            assert!(
                !code.contains(forbidden),
                "dryrun.rs must not use {forbidden}"
            );
        }
    }
}
