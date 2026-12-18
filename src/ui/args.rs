// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Command-line parsing shared by all commands: the table of known options, the `--key value`
//! parser and the helpers that turn options into engine settings.
//!
//! A new option is declared in [`FLAGS`] (no value) or [`VALUES`] (takes a value); a test checks
//! that every option a command reads is declared here. Add it to `help.rs` as well.
use crate::{policy, risk, scan};
use std::collections::BTreeMap;

pub(super) const FLAGS: &[&str] = &[
    "capture-hashes",
    "quiet",
    "fail-on-findings",
    "arp-sweep",
    "adaptive-syn",
    "adaptive-tcp",
    "no-adaptive-tcp",
    "jarm",
    "favicon",
    "record-wire",
    "no-dedup",
    "progress",
    "no-reassembly",
    "tcp-only",
    "arp",
    "ot",
    "dns",
    "tui",
    "fast",
    "syn",
    "services",
    "udp",
    "os",
    "trace",
    "deep",
    "learn",
    "dhcp-discover",
    "report-missing",
    "dry-run",
    "no-scan",
    "yes-public",
    "allow-out-of-scope",
    "no-backoff",
    "sent-log",
    "randomize",
    "stream",
    "early-stop",
    "spray",
    "spray-all",
    "allow-non-loopback",
    "insecure",
    "no-follow",
    "no-robots",
    "no-probes",
    "no-report",
    "incremental",
    "ipv6-discover",
    "credentials",
    "no-credentials",
    "oob",
    "no-oob",
    "keep-plaintext",
];
pub(super) const VALUES: &[&str] = &[
    "feeds",
    "top",
    "nvd",
    "csaf",
    "sboms",
    "vex",
    "dt-project",
    "dt-version",
    "sbom-vendor",
    "sbom-product",
    "sbom-version",
    "model",
    "maintenance",
    "zones",
    "from",
    "record",
    "replay-check",
    "kev",
    "epss",
    "sort",
    "ports",
    "ignore",
    "history",
    "cves",
    "webhook",
    "webhook-env",
    "syslog",
    "alert-timeout",
    "renotify-hours",
    "trace-method",
    "trace-port",
    "top-ports",
    "udp-ports",
    "max-hops",
    "probes",
    "protocols",
    "script",
    "interval",
    "cycles",
    "dhcp-allow",
    "min-severity",
    "baseline",
    "listen-seconds",
    "alerts",
    "pcap",
    "retries",
    "rate",
    "parallel",
    "workers",
    "timeout",
    "format",
    "output",
    "db",
    "interface",
    "source-ip",
    "source-mac",
    "seconds",
    "unit",
    "rack",
    "slot",
    "json-schema",
    "on-alert",
    "on-alert-dir",
    "service-name",
    "owner",
    "tag",
    "untag",
    "criticality",
    "expected",
    "since",
    "push",
    "token-env",
    "netbox-site",
    "netbox-role",
    "netbox-device-type",
    "index",
    "scope",
    "scope-file",
    "preset",
    "broadcast",
    "targets-file",
    "full-every",
    "keep",
    "older-than",
    "days",
    "base",
    "payload",
    "pack",
    "verify-pack",
    "melsec-port",
    "dnp3-address",
    "dnp3-master",
    "snmp-community",
    "snmp-community-env",
    "snmp-version",
    "snmp-v3",
    "policy",
    "max-hazard",
    "only",
    "skip",
    "cleanup",
    "profile",
    "read",
    "start",
    "count",
    "sensor",
    "family",
    "verify-capture",
    "suricata",
    "tier",
    "engagement",
    "route",
    "target",
    "user",
    "creds",
    "password-env",
    "lockout-threshold",
    "lockout-window",
    "protocol",
    "bind",
    "dns-port",
    "token",
    "max-hits",
    "vault",
    "kdc",
    "realm",
    "users",
    "user-file",
    "ldap",
    "domain",
    "port",
    "to",
    "max-body",
    "pages",
    "depth",
    "max-probes",
    "delay",
    "attempts",
    "passphrase-env",
];
pub(super) fn options(args: &[String]) -> Result<(Vec<String>, BTreeMap<String, String>), String> {
    let (flags, values) = (FLAGS, VALUES);
    let mut positional = vec![];
    let mut opts = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        if let Some(key) = args[i].strip_prefix("--") {
            if flags.contains(&key) {
                opts.insert(key.into(), "true".into());
            } else if values.contains(&key) {
                i += 1;
                opts.insert(
                    key.into(),
                    args.get(i)
                        .filter(|v| !v.starts_with("--"))
                        .ok_or_else(|| format!("Missing --{key} value"))?
                        .clone(),
                );
            } else {
                return Err(format!("Unknown option --{key}"));
            }
        } else {
            positional.push(args[i].clone());
        }
        i += 1;
    }
    Ok((positional, opts))
}
pub(super) fn number<T: std::str::FromStr>(
    opts: &BTreeMap<String, String>,
    key: &str,
    default: T,
) -> Result<T, String> {
    match opts.get(key) {
        Some(s) => s.parse().map_err(|_| format!("Invalid --{key}")),
        None => Ok(default),
    }
}
/// The scan settings of the command line: the options on top of the defaults, or, with
/// `--preset NAME`, on top of that preset (see [`crate::presets`]; an option given explicitly
/// wins over what the preset sets). `plant` is passive and refused here.
pub(super) fn scan_settings(opts: &BTreeMap<String, String>) -> Result<scan::Settings, String> {
    let cli = settings_from_options(opts)?;
    let Some(name) = opts.get("preset") else {
        return Ok(cli);
    };
    let mut s = crate::presets::Preset::parse(name)?.settings(&cli)?;
    // The policy is not a preset's business: the dials on the command line decide, and the
    // preset must not reset them to the default.
    s.policy = cli.policy.clone();
    // Nor are the fields a preset never sets: a pivot route and a protocol filter typed on the
    // command line must survive `--preset`, or the run would silently go direct/wide while the
    // policy had already been raised for the route.
    s.route = cli.route.clone();
    s.protocols = cli.protocols.clone();
    // A timing profile is part of what the user asked for; `Preset::settings` builds from the
    // typed options only, so re-apply the profile to the preset base.
    if let Some(profile) = opts.get("profile") {
        apply_profile(profile, &mut s, opts)?;
    }
    // What the user typed beats the preset.
    let has = |k: &str| opts.contains_key(k);
    for (key, field) in [
        ("tcp-only", &mut s.tcp_only),
        ("arp", &mut s.arp),
        ("ot", &mut s.ot),
        ("dns", &mut s.dns),
        ("syn", &mut s.syn),
        ("arp-sweep", &mut s.arp_sweep),
        ("adaptive-syn", &mut s.syn_adaptive),
        ("adaptive-tcp", &mut s.tcp_adaptive),
        ("jarm", &mut s.jarm),
        ("favicon", &mut s.favicon),
        ("trace", &mut s.trace),
        ("services", &mut s.services),
        ("udp", &mut s.udp),
        ("os", &mut s.os_detect),
    ] {
        if has(key) {
            *field = true;
        }
    }
    if has("deep") {
        (s.services, s.udp, s.os_detect) = (true, true, true);
    }
    if has("fast") {
        s.safe = false;
    }
    // The route is a traversal: a preset cannot make it direct, and the policy checks below have
    // already been done on the typed value.
    s.route = cli.route.clone();
    s.protocols = cli.protocols.clone();
    // The ceiling still wins over --fast: an observe-only run is a Safe Mode run.
    let effective = s.policy.resolve();
    if effective.forces_safe_mode() {
        s.safe = true;
    }
    // A preset may have re-enabled a feature the policy refuses; the policy has the last word.
    effective.apply_to(&mut s);
    if has("no-backoff") {
        s.backoff = false;
    }
    if has("no-adaptive-tcp") {
        s.tcp_adaptive = false;
    }
    if has("ports") || has("ot") || has("top-ports") {
        s.ports = cli.ports.clone();
    }
    if has("workers") {
        s.workers = cli.workers;
    }
    if has("timeout") {
        (s.port_timeout, s.ping_timeout) = (cli.port_timeout, cli.ping_timeout);
    }
    if has("udp-ports") {
        (s.udp_ports, s.udp) = (cli.udp_ports.clone(), true);
    }
    if has("trace-method") {
        (s.trace_method, s.trace) = (cli.trace_method, true);
    }
    if has("trace-port") {
        s.trace_port = cli.trace_port;
    }
    if has("max-hops") {
        s.trace_hops = cli.trace_hops;
    }
    if has("retries") {
        s.retries = cli.retries;
    }
    if has("rate") {
        s.max_rate = cli.max_rate;
    }
    if has("parallel") {
        s.port_parallel = cli.port_parallel;
    }
    // Options no preset sets: their option value is the default unless typed, so take it as is.
    // Dropping --melsec-port here would let generic probes reach the PLC port it protects.
    (s.melsec_port, s.dnp3_address, s.dnp3_master) =
        (cli.melsec_port, cli.dnp3_address, cli.dnp3_master);
    (s.snmp, s.snmp_ref) = (cli.snmp.clone(), cli.snmp_ref.clone());
    (s.ipv6_discover, s.record, s.early_stop, s.partial_events) = (
        cli.ipv6_discover,
        cli.record,
        cli.early_stop,
        cli.partial_events,
    );
    for (key, f) in [
        ("unit", cli.modbus_unit),
        ("rack", cli.s7_rack),
        ("slot", cli.s7_slot),
    ] {
        if has(key) {
            match key {
                "unit" => s.modbus_unit = f,
                "rack" => s.s7_rack = f,
                _ => s.s7_slot = f,
            }
        }
    }
    // The policy has the last word over the preset, the profile and the typed options, whichever
    // of them switched a feature on.
    s.policy.resolve().apply_to(&mut s);
    Ok(s)
}
fn settings_from_options(opts: &BTreeMap<String, String>) -> Result<scan::Settings, String> {
    let mut s = scan::Settings {
        scan_nonresponders: true,
        probes: 1,
        ..Default::default()
    };
    if let Some(p) = opts.get("ports") {
        s.ports = p.clone();
    } else if opts.contains_key("ot") {
        s.ports = "80,443,102,502,1883,1911,4840,9600,44818".into();
    }
    s.workers = number(opts, "workers", 1024)?;
    if !(1..=4096).contains(&s.workers) {
        return Err("Workers must be 1–4096".into());
    }
    s.port_timeout = number(opts, "timeout", 2000)?;
    if !(1..=10000).contains(&s.port_timeout) {
        return Err("Timeout must be 1–10000 ms".into());
    }
    s.ping_timeout = s.port_timeout;
    s.tcp_only = opts.contains_key("tcp-only");
    s.arp = opts.contains_key("arp");
    s.ot = opts.contains_key("ot");
    s.dns = opts.contains_key("dns");
    s.safe = !opts.contains_key("fast");
    s.syn = opts.contains_key("syn");
    let deep = opts.contains_key("deep");
    s.services = deep || opts.contains_key("services");
    s.udp = deep || opts.contains_key("udp");
    s.os_detect = deep || opts.contains_key("os");
    s.trace = opts.contains_key("trace");
    // Opt-in transmitting features; the engine ignores them in Safe Mode (without --fast).
    s.arp_sweep = opts.contains_key("arp-sweep");
    s.syn_adaptive = opts.contains_key("adaptive-syn");
    // On by default since it only shortens waits; `--adaptive-tcp` is still accepted.
    s.tcp_adaptive = !opts.contains_key("no-adaptive-tcp");
    s.jarm = opts.contains_key("jarm");
    s.favicon = opts.contains_key("favicon");
    // On by default; it only ever slows a host down (see `backoff`).
    s.backoff = !opts.contains_key("no-backoff");
    s.record = opts.contains_key("record");
    (s.snmp, s.snmp_ref) = snmp_config(opts)?;
    s.ipv6_discover = opts.contains_key("ipv6-discover");
    if let Some(m) = opts.get("trace-method") {
        s.trace_method = trace_method(m)?;
        s.trace = true;
    }
    if let Some(p) = opts.get("trace-port") {
        s.trace_port = trace_port(p)?;
    }
    s.trace_hops = number(opts, "max-hops", 20)?;
    if !(1..=64).contains(&s.trace_hops) {
        return Err("Max hops must be 1-64".into());
    }
    if let Some(p) = opts.get("udp-ports") {
        s.udp_ports = p.clone();
        s.udp = true;
    }
    s.probe_file = opts.get("probes").cloned().unwrap_or_default();
    // `--protocols`: only these service detectors run (empty: all).
    s.protocols = opts
        .get("protocols")
        .map(|list| {
            list.split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if let Some(unknown) = s.protocols.iter().find(|p| {
        !p.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    }) {
        return Err(format!(
            "--protocols: {unknown:?} is not a protocol name (letters, digits, - _ .)"
        ));
    }
    s.delay = 0;
    s.retries = number(opts, "retries", 1)?;
    if s.retries > 5 {
        return Err("Retries must be 0-5".into());
    }
    s.max_rate = number(opts, "rate", 0)?;
    s.port_parallel = number(opts, "parallel", 64)?;
    if !(1..=1024).contains(&s.port_parallel) {
        return Err("Parallel must be 1-1024".into());
    }
    if let Some(n) = opts.get("top-ports") {
        s.ports = format!("{},top:{n}", s.ports);
    }
    s.interface = opts.get("interface").cloned().unwrap_or_default();
    s.source_ip = opts.get("source-ip").cloned().unwrap_or_default();
    s.source_mac = opts.get("source-mac").cloned().unwrap_or_default();
    s.modbus_unit = number(opts, "unit", 1)?;
    s.s7_rack = number(opts, "rack", 0)?;
    s.s7_slot = number(opts, "slot", 2)?;
    s.scripts = opts.get("script").cloned().unwrap_or_default();
    s.early_stop = opts.contains_key("early-stop");
    ot_opt_ins(opts, &mut s)?;
    s.partial_events = opts.contains_key("stream");
    // The timing profile fills whatever the command line did not type, then the policy has the
    // last word over both.
    if let Some(name) = opts.get("profile") {
        apply_profile(name, &mut s, opts)?;
    }
    s.policy = policy_from_options(opts)?;
    // A pivot route is a traversal: turning one on raises the run's ceiling, because typing the
    // route is the operator asking for it (P3). An explicit lower `--max-hazard` is a conflict and
    // is refused rather than silently overridden; `strict` refuses the route outright.
    s.route = opts.get("route").cloned().unwrap_or_default();
    if !s.route.is_empty() {
        crate::transport::Route::parse(&s.route)?;
        match s.policy.max_hazard {
            // An explicit ceiling below traverse cannot carry a route.
            Some(h) if h.rank() < policy::Hazard::Traverse.rank() => {
                return Err(format!(
                    "--max-hazard {} is below traverse, which --route needs; raise it or drop the route",
                    h.id()
                ));
            }
            Some(_) => {}
            // No explicit ceiling: strict is observe-only, so it refuses the traversal; every
            // other preset is raised to traverse because typing the route is the consent.
            None if s.policy.preset == policy::PolicyPreset::Strict => {
                return Err(
                    "The strict policy is observe-only, so it cannot traverse a pivot; use \
                     --max-hazard traverse or --policy standard"
                        .into(),
                );
            }
            None => s.policy.max_hazard = Some(policy::Hazard::Traverse),
        }
    }
    let effective = s.policy.resolve();
    // An observe ceiling and Safe Mode mean the same thing, so asking for one asks for both.
    // (P3: the dial never silently narrows the run beyond what its name promises.)
    if effective.forces_safe_mode() {
        s.safe = true;
    }
    // Credentials requested by name but forbidden by the dial are a contradiction, not a silent
    // skip: say which flag changes the answer. Checked before `apply_to`, which would otherwise
    // drop the setting and leave nothing to report.
    if s.snmp.is_some() && !effective.credentials {
        return Err(
            "SNMP credentials were given but the policy forbids credentialed techniques; \
                    add --credentials (or use --policy lab/yolo)"
                .into(),
        );
    }
    // A refused technique is really switched off, not just recorded.
    effective.apply_to(&mut s);
    Ok(s)
}
/// `--profile fast|audit|sneaky|ctf|ot-safe`: a named timing and safety posture, applied after
/// the explicit options so that anything typed on the command line wins over the profile. The
/// policy ceiling still has the last word (see `policy`).
#[allow(clippy::too_many_lines)]
fn apply_profile(
    name: &str,
    s: &mut scan::Settings,
    opts: &BTreeMap<String, String>,
) -> Result<(), String> {
    // A field the user typed is never overridden by a profile.
    let typed = |key: &str| opts.contains_key(key);
    let fast = typed("fast");
    match name {
        "fast" => {
            s.safe = false;
        }
        // A careful default audit: Safe Mode, a modest ceiling on the send rate, retries kept.
        "audit" => {
            if !fast {
                s.safe = true;
            }
            if !typed("rate") {
                s.max_rate = 100;
            }
        }
        // As quiet as the engine can be: no retransmission, one probe per host at a time.
        "sneaky" => {
            s.safe = false;
            if !typed("rate") {
                s.max_rate = 10;
            }
            if !typed("retries") {
                s.retries = 0;
            }
            if !typed("parallel") {
                s.port_parallel = 1;
            }
            if !typed("adaptive-syn") {
                s.syn_adaptive = false;
            }
            if !typed("jarm") {
                s.jarm = false;
            }
            if !typed("favicon") {
                s.favicon = false;
            }
        }
        // Maximum work rate for a lab you own.
        "ctf" => {
            s.safe = false;
            if !typed("rate") {
                s.max_rate = 0;
            }
            if !typed("parallel") {
                s.port_parallel = 1024;
            }
            if !typed("workers") {
                s.workers = 2048;
            }
        }
        // A plant network: Safe Mode plus nothing that transmits beyond a socket connect.
        "ot-safe" => {
            if !fast {
                s.safe = true;
            }
            for (key, field) in [
                ("syn", &mut s.syn),
                ("adaptive-syn", &mut s.syn_adaptive),
                ("arp-sweep", &mut s.arp_sweep),
                ("trace", &mut s.trace),
                ("jarm", &mut s.jarm),
                ("favicon", &mut s.favicon),
            ] {
                if !typed(key) {
                    *field = false;
                }
            }
            s.ot = true;
        }
        other => {
            return Err(format!(
                "Unknown --profile {other}; use fast, audit, sneaky, ctf or ot-safe"
            ));
        }
    }
    Ok(())
}
/// `--policy`, `--max-hazard`, `--only`, `--skip`, `--credentials`/`--no-credentials`,
/// `--oob`/`--no-oob` and `--cleanup` (PLAN.md W1). Every unknown value is an error that names
/// the valid ones rather than being ignored.
pub(super) fn policy_from_options(
    opts: &BTreeMap<String, String>,
) -> Result<policy::Policy, String> {
    let mut p = policy::Policy::default();
    if let Some(name) = opts.get("policy") {
        p.preset = policy::PolicyPreset::parse(name)
            .ok_or_else(|| format!("Unknown --policy {name}; use strict, standard, lab or yolo"))?;
    }
    if let Some(h) = opts.get("max-hazard") {
        p.max_hazard = Some(policy::Hazard::parse(h).ok_or_else(|| {
            format!("Unknown --max-hazard {h}; use observe, elicit, traverse, mutate or ot-read")
        })?);
    }
    if let Some(list) = opts.get("only") {
        p.only = techniques(list, "--only")?;
    }
    if let Some(list) = opts.get("skip") {
        p.skip = techniques(list, "--skip")?;
    }
    p.credentials = toggle(opts, "credentials", "no-credentials")?;
    p.oob = toggle(opts, "oob", "no-oob")?;
    if let Some(c) = opts.get("cleanup") {
        p.cleanup =
            Some(policy::Cleanup::parse(c).ok_or_else(|| {
                format!("Unknown --cleanup {c}; use always, on-failure or never")
            })?);
    }
    Ok(p)
}

/// The gate a standalone command sends through: the run's policy lease and, when `--route` was
/// typed, the parsed pivot.
///
/// Typing the route is the consent for the traversal (the same rule a scan follows), so the
/// ceiling is raised to `traverse`. Without this the command's own gate would carry no route and
/// silently connect directly, which is exactly what the operator asked it not to do.
pub(super) fn gate_from_options(
    opts: &BTreeMap<String, String>,
) -> Result<crate::core::Gate, String> {
    let mut policy = policy_from_options(opts)?;
    let gate = crate::core::Gate::unlimited();
    let Some(spec) = opts.get("route").filter(|s| !s.trim().is_empty()) else {
        return Ok(gate.with_lease(crate::authority::Lease::unbounded(&policy.resolve())));
    };
    let route = crate::transport::Route::parse(spec)?;
    match policy.max_hazard {
        Some(h) if h.rank() < policy::Hazard::Traverse.rank() => {
            return Err(format!(
                "--max-hazard {} is below traverse, which --route needs; raise it or drop the route",
                h.id()
            ));
        }
        Some(_) => {}
        None if policy.preset == policy::PolicyPreset::Strict => {
            return Err(
                "The strict policy is observe-only, so it cannot traverse a pivot; use \
                 --max-hazard traverse or --policy standard"
                    .into(),
            );
        }
        None => policy.max_hazard = Some(policy::Hazard::Traverse),
    }
    let effective = policy.resolve();
    Ok(gate
        .with_route(std::sync::Arc::new(route))
        .with_lease(crate::authority::Lease::unbounded(&effective)))
}
/// A comma list of technique ids (`--only`, `--skip`).
fn techniques(list: &str, flag: &str) -> Result<Vec<policy::Technique>, String> {
    let mut out = vec![];
    for part in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let t = policy::Technique::parse(part).ok_or_else(|| {
            format!("{flag}: unknown technique \"{part}\"; run `policy list` for the ids")
        })?;
        if !out.contains(&t) {
            out.push(t);
        }
    }
    if out.is_empty() {
        return Err(format!("{flag} needs at least one technique id"));
    }
    Ok(out)
}
/// A pair of opposite flags (`--oob`/`--no-oob`): set, unset, or leave the preset's default.
fn toggle(opts: &BTreeMap<String, String>, on: &str, off: &str) -> Result<Option<bool>, String> {
    match (opts.contains_key(on), opts.contains_key(off)) {
        (true, true) => Err(format!("--{on} and --{off} contradict each other")),
        (true, false) => Ok(Some(true)),
        (false, true) => Ok(Some(false)),
        (false, false) => Ok(None),
    }
}
/// `--melsec-port`, `--dnp3-address` and `--dnp3-master`: the two OT requests that have no safe
/// default and so need an address the user gives. They are read-only identification like the rest
/// of `--ot` and need it. A port or address that could do harm is refused here, not clamped.
fn ot_opt_ins(opts: &BTreeMap<String, String>, s: &mut scan::Settings) -> Result<(), String> {
    let wants = |key: &str| opts.contains_key(key);
    if (wants("melsec-port") || wants("dnp3-address") || wants("dnp3-master")) && !s.ot {
        return Err("--melsec-port, --dnp3-address and --dnp3-master need --ot".into());
    }
    if wants("melsec-port") {
        let port: u16 = number(opts, "melsec-port", 0)?;
        if port < 1024 || crate::service::is_ot_port_candidate(port) {
            return Err(format!(
                "--melsec-port {port}: the MC protocol is read only on a port above 1023 that has no protocol of its own here (the usual ones are 5006, 5007 or the one set in the PLC's Ethernet parameters)"
            ));
        }
        s.melsec_port = port;
    }
    // The request goes only to a port that was found open, so the port must be among those scanned
    // (a scan never adds a port by itself).
    let scanned = scan::parse_ports(&s.ports).unwrap_or_default();
    if s.melsec_port != 0 && !scanned.contains(&s.melsec_port) {
        return Err(format!(
            "--melsec-port {0} must also be in --ports (the MC request goes only to a port found open); add --ports ...,{0}",
            s.melsec_port
        ));
    }
    if wants("dnp3-master") && !wants("dnp3-address") {
        return Err("--dnp3-master needs --dnp3-address".into());
    }
    if wants("dnp3-address") {
        let address: u32 = number(opts, "dnp3-address", 0)?;
        let master: u32 = number(opts, "dnp3-master", 1)?;
        let (address, master) = (
            u16::try_from(address).map_err(|_| "--dnp3-address is 0 to 65519")?,
            u16::try_from(master).map_err(|_| "--dnp3-master is 0 to 65519")?,
        );
        if crate::ot_readonly::Dnp3Request::new(
            address,
            master,
            crate::ot_readonly::Dnp3Function::ReadClass0,
        )
        .is_none()
        {
            return Err(format!(
                "--dnp3-address {address} (master {master}): the address must be a unicast address (0 to 65519, broadcast and reserved addresses are never used) and differ from the master's"
            ));
        }
        if !scanned.contains(&20000) {
            return Err(
                "--dnp3-address needs tcp/20000 among the scanned ports (--ports ...,20000): the request goes only to a port found open"
                    .into(),
            );
        }
        s.dnp3_address = Some(address);
        s.dnp3_master = master;
    }
    Ok(())
}
/// `--snmp-community` / `--snmp-community-env` / `--snmp-version` or `--snmp-v3`: the credentials
/// of the SNMP read, and the form that may be saved with the scan (names of environment
/// variables only). The v3 secrets come from the environment variables named in the option,
/// never from the command line; a community string given with `--snmp-community` is used for
/// this run only and has no saved form.
pub(super) fn snmp_config(
    opts: &BTreeMap<String, String>,
) -> Result<
    (
        Option<crate::snmp::SnmpConfig>,
        Option<crate::snmp::SnmpRef>,
    ),
    String,
> {
    use crate::snmp::{SnmpConfig, SnmpRef};
    let (community, community_env, v3) = (
        opts.get("snmp-community"),
        opts.get("snmp-community-env"),
        opts.get("snmp-v3"),
    );
    if [community.is_some(), community_env.is_some(), v3.is_some()]
        .iter()
        .filter(|set| **set)
        .count()
        > 1
    {
        return Err(
            "Use one of --snmp-community, --snmp-community-env and --snmp-v3, not several".into(),
        );
    }
    if opts.contains_key("snmp-version") && community.is_none() && community_env.is_none() {
        return Err(
            "--snmp-version needs --snmp-community or --snmp-community-env (SNMPv3 has --snmp-v3)"
                .into(),
        );
    }
    let version = opts.get("snmp-version").map_or("2c", String::as_str);
    if let Some(c) = community {
        return Ok((Some(SnmpConfig::community(version, c)?), None));
    }
    if let Some(name) = community_env {
        let saved = SnmpRef::community(version, name)?;
        let config = saved.resolve(|n| std::env::var(n).ok())?;
        return Ok((Some(config), Some(saved)));
    }
    match v3 {
        Some(spec) => {
            let saved = SnmpRef::v3(spec)?;
            let config = saved.resolve(|n| std::env::var(n).ok())?;
            Ok((Some(config), Some(saved)))
        }
        None => Ok((None, None)),
    }
}
pub(super) fn trace_method(text: &str) -> Result<crate::trace::TraceMethod, String> {
    serde_json::from_value(serde_json::Value::String(text.to_lowercase()))
        .map_err(|_| "Trace method must be icmp, tcp or udp".to_string())
}
pub(super) fn trace_port(text: &str) -> Result<u16, String> {
    let port: u16 = text
        .parse()
        .ok()
        .filter(|p| *p != 0)
        .ok_or("Trace port must be 1-65535")?;
    if !crate::trace::trace_port_allowed(port) {
        return Err(format!(
            "Trace port {port} is an OT or printer port; TCP traceroute never uses those"
        ));
    }
    Ok(port)
}
/// `--min-severity` for `findings` and for the `diff` gate (default `info`).
pub(super) fn min_severity(opts: &BTreeMap<String, String>) -> Result<risk::Severity, String> {
    risk::Severity::parse(
        opts.get("min-severity")
            .map(String::as_str)
            .unwrap_or("info"),
    )
    .ok_or_else(|| "Severity must be info, low, medium, high or critical".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::testutil::args;

    #[test]
    fn monitor_alerts_option_is_accepted() {
        let (pos, opts) = options(&args(&[
            "10.0.0.0/24",
            "--alerts",
            "alerts.jsonl",
            "--learn",
        ]))
        .unwrap();
        assert_eq!(pos, ["10.0.0.0/24"]);
        assert_eq!(opts["alerts"], "alerts.jsonl");
        assert_eq!(opts["learn"], "true");
        assert!(
            options(&args(&["--alerts"]))
                .unwrap_err()
                .contains("Missing --alerts")
        );
        assert!(
            options(&args(&["--bogus"]))
                .unwrap_err()
                .contains("Unknown")
        );
    }

    #[test]
    fn every_option_read_by_a_command_is_declared() {
        // Every source file of the `ui` module tree, so a command in a new file is covered too.
        fn sources(dir: &std::path::Path, out: &mut String) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    sources(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push_str(&std::fs::read_to_string(path).unwrap());
                }
            }
        }
        let mut src = String::new();
        sources(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ui"),
            &mut src,
        );
        let mut keys = std::collections::BTreeSet::new();
        for pattern in [
            "opts.get(\"",
            "opts.contains_key(\"",
            "number(opts, \"",
            "number(&opts, \"",
        ] {
            for part in src.split(pattern).skip(1) {
                keys.insert(part.split('"').next().unwrap().to_string());
            }
        }
        assert!(keys.len() > 30, "{keys:?}");
        for k in &keys {
            assert!(
                FLAGS.contains(&k.as_str()) || VALUES.contains(&k.as_str()),
                "--{k} is read but not declared"
            );
        }
        for &k in FLAGS {
            assert!(!VALUES.contains(&k), "--{k} is both flag and value");
        }
    }

    #[test]
    fn snmp_options_build_the_credentials_and_never_take_a_passphrase() {
        let parse = |list: &[&str]| scan_settings(&options(&args(list)).unwrap().1);
        // no option, no SNMP (and it is not "public" by default)
        assert!(parse(&[]).unwrap().snmp.is_none());
        let c = parse(&["--snmp-community", "s3cret"])
            .unwrap()
            .snmp
            .unwrap();
        assert_eq!(c.version(), crate::snmp::Version::V2c);
        assert!(!format!("{c:?}").contains("s3cret"));
        let c = parse(&["--snmp-community", "x", "--snmp-version", "1"])
            .unwrap()
            .snmp
            .unwrap();
        assert_eq!(c.version(), crate::snmp::Version::V1);
        assert!(parse(&["--snmp-community", "x", "--snmp-version", "3"]).is_err());
        assert!(parse(&["--snmp-version", "2c"]).is_err());
        assert!(parse(&["--snmp-community", "x", "--snmp-v3", "u"]).is_err());
        // v3 names an environment variable (PATH exists everywhere and is long enough)
        let c = parse(&["--snmp-v3", "monitor:sha256:PATH:aes:PATH"])
            .unwrap()
            .snmp
            .unwrap();
        assert_eq!(c.version(), crate::snmp::Version::V3);
        assert!(!format!("{c:?}").contains("PATH") || format!("{c:?}").contains("hidden"));
        let e = parse(&["--snmp-v3", "monitor:sha:NS_TEST_NO_SUCH_VARIABLE"]).unwrap_err();
        assert!(e.contains("not set"), "{e}");
        let e = parse(&["--snmp-v3", "monitor:sha:my passphrase here"]).unwrap_err();
        assert!(e.contains("environment variable"), "{e}");
        assert!(
            !e.contains("passphrase here"),
            "a mistyped passphrase is never echoed: {e}"
        );
        // a community string given on the command line has no saved form; names have
        let s = parse(&["--snmp-community", "s3cret"]).unwrap();
        assert!(s.snmp.is_some() && s.snmp_ref.is_none());
        let s = parse(&["--snmp-v3", "monitor:sha256:PATH:aes:PATH"]).unwrap();
        let saved = serde_json::to_string(&s.snmp_ref).unwrap();
        assert_eq!(saved, r#"{"v3":{"spec":"monitor:sha256:PATH:aes:PATH"}}"#);
        // the weak algorithms are accepted when named
        let s = parse(&["--snmp-v3", "monitor:md5:PATH:des:PATH"]).unwrap();
        assert_eq!(s.snmp.unwrap().weak_crypto().len(), 2);
        // --snmp-community-env: a variable name, never the community; one SNMP option at a time
        let e = parse(&["--snmp-community-env", "NS_TEST_NO_SUCH_VARIABLE"]).unwrap_err();
        assert!(e.contains("not set"), "{e}");
        let e = parse(&["--snmp-community-env", "my community"]).unwrap_err();
        assert!(
            e.contains("environment variable") && !e.contains("my community"),
            "{e}"
        );
        assert!(parse(&["--snmp-community-env", "PATH", "--snmp-community", "x"]).is_err());
        assert!(parse(&["--snmp-community-env", "PATH", "--snmp-v3", "u"]).is_err());
        assert!(
            parse(&[
                "--snmp-version",
                "1",
                "--snmp-community-env",
                "NS_TEST_NO_SUCH_VARIABLE"
            ])
            .unwrap_err()
            .contains("not set")
        );
    }

    #[test]
    fn the_mc_port_and_the_dnp3_address_are_opt_in_and_checked() {
        let parse = |list: &[&str]| scan_settings(&options(&args(list)).unwrap().1);
        // off by default
        let s = parse(&["--ot"]).unwrap();
        assert_eq!((s.melsec_port, s.dnp3_address, s.dnp3_master), (0, None, 1));
        // given
        let s = parse(&["--ot", "--ports", "80,15007", "--melsec-port", "15007"]).unwrap();
        assert_eq!(s.melsec_port, 15007);
        let s = parse(&[
            "--ot",
            "--ports",
            "80,20000",
            "--dnp3-address",
            "10",
            "--dnp3-master",
            "3",
        ])
        .unwrap();
        assert_eq!((s.dnp3_address, s.dnp3_master), (Some(10), 3));
        // they need --ot and the port among the scanned ones
        for (list, text) in [
            (
                vec!["--ports", "15007", "--melsec-port", "15007"],
                "need --ot",
            ),
            (
                vec!["--ot", "--ports", "80", "--melsec-port", "15007"],
                "must also be in --ports",
            ),
            (
                vec!["--ot", "--ports", "80", "--dnp3-address", "10"],
                "tcp/20000",
            ),
            (vec!["--ot", "--dnp3-master", "3"], "needs --dnp3-address"),
            // an industrial port with a protocol of its own, a well-known low port, port 0
            (
                vec!["--ot", "--ports", "502", "--melsec-port", "502"],
                "above 1023",
            ),
            (
                vec!["--ot", "--ports", "80", "--melsec-port", "80"],
                "above 1023",
            ),
            (
                vec!["--ot", "--ports", "44818", "--melsec-port", "44818"],
                "above 1023",
            ),
            (
                vec!["--ot", "--ports", "20000", "--melsec-port", "20000"],
                "above 1023",
            ),
            (
                vec!["--ot", "--ports", "80", "--melsec-port", "0"],
                "above 1023",
            ),
            // DNP3 broadcast and reserved addresses, the master's own address, out of range
            (
                vec!["--ot", "--ports", "20000", "--dnp3-address", "65535"],
                "unicast",
            ),
            (
                vec!["--ot", "--ports", "20000", "--dnp3-address", "65532"],
                "unicast",
            ),
            (
                vec!["--ot", "--ports", "20000", "--dnp3-address", "65520"],
                "unicast",
            ),
            (
                vec!["--ot", "--ports", "20000", "--dnp3-address", "1"],
                "differ",
            ),
            (
                vec![
                    "--ot",
                    "--ports",
                    "20000",
                    "--dnp3-address",
                    "10",
                    "--dnp3-master",
                    "65535",
                ],
                "unicast",
            ),
            (
                vec!["--ot", "--ports", "20000", "--dnp3-address", "70000"],
                "0 to 65519",
            ),
        ] {
            let e = parse(&list).unwrap_err();
            assert!(e.contains(text), "{list:?}: {e}");
        }
        assert!(parse(&["--ot", "--ports", "20000", "--dnp3-address", "65519"]).is_ok());
        assert!(parse(&["--ot", "--ports", "20000", "--dnp3-address", "0"]).is_ok());
    }

    #[test]
    fn timing_profiles_set_the_posture_and_explicit_options_win() {
        let parse = |list: &[&str]| scan_settings(&options(&args(list)).unwrap().1);
        let fast = parse(&["--profile", "fast"]).unwrap();
        assert!(!fast.safe);
        let audit = parse(&["--profile", "audit"]).unwrap();
        assert!(audit.safe && audit.max_rate == 100);
        let sneaky = parse(&["--profile", "sneaky"]).unwrap();
        assert!(
            !sneaky.safe
                && sneaky.max_rate == 10
                && sneaky.retries == 0
                && sneaky.port_parallel == 1
        );
        let ctf = parse(&["--profile", "ctf"]).unwrap();
        assert!(!ctf.safe && ctf.port_parallel == 1024 && ctf.workers == 2048);
        let ot = parse(&["--profile", "ot-safe"]).unwrap();
        assert!(ot.safe && ot.ot && !ot.syn && !ot.trace);
        // An option typed on the command line beats the profile.
        let explicit = parse(&["--profile", "sneaky", "--parallel", "8", "--rate", "50"]).unwrap();
        assert_eq!((explicit.port_parallel, explicit.max_rate), (8, 50));
        // The policy ceiling beats the profile.
        let strict = parse(&["--profile", "fast", "--policy", "strict"]).unwrap();
        assert!(strict.safe, "an observe ceiling still forces Safe Mode");
        assert!(parse(&["--profile", "turbo"]).is_err());
    }

    #[test]
    fn policy_options_resolve_into_the_scan_settings() {
        let parse = |list: &[&str]| scan_settings(&options(&args(list)).unwrap().1);
        let (_, opts) = options(&args(&[])).unwrap();
        let s = scan_settings(&opts).unwrap();
        assert_eq!(s.policy, policy::Policy::default());
        assert!(s.safe, "the default policy does not lift Safe Mode");

        let (_, opts) = options(&args(&["--policy", "strict"])).unwrap();
        let s = scan_settings(&opts).unwrap();
        assert_eq!(s.policy.preset, policy::PolicyPreset::Strict);
        assert!(s.safe, "strict forces Safe Mode");
        // Strict plus --fast: the ceiling still wins.
        let (_, opts) = options(&args(&["--policy", "strict", "--fast"])).unwrap();
        assert!(scan_settings(&opts).unwrap().safe);

        let (_, opts) = options(&args(&[
            "--policy",
            "lab",
            "--max-hazard",
            "observe",
            "--only",
            "tcp-connect,http",
            "--skip",
            "http",
            "--no-oob",
            "--cleanup",
            "never",
        ]))
        .unwrap();
        let s = scan_settings(&opts).unwrap();
        let e = s.policy.resolve();
        assert_eq!(s.policy.preset, policy::PolicyPreset::Lab);
        assert_eq!(e.ceiling, policy::Hazard::Observe);
        assert_eq!(e.only.len(), 2);
        assert_eq!(e.skip.len(), 1);
        assert!(!e.oob);
        assert_eq!(e.cleanup, policy::Cleanup::Never);
        assert_eq!(
            e.allows(policy::Technique::Http),
            Err(policy::Denial::Skipped)
        );
        assert!(
            e.allows(policy::Technique::TcpConnect).is_ok(),
            "tcp-connect is observe, so an observe ceiling must not refuse it"
        );

        // Unknown values are errors that name the valid ones.
        for (list, text) in [
            (vec!["--policy", "turbo"], "strict, standard, lab or yolo"),
            (vec!["--max-hazard", "nope"], "observe, elicit"),
            (vec!["--only", "nope"], "unknown technique"),
            (
                vec!["--cleanup", "sometimes"],
                "always, on-failure or never",
            ),
        ] {
            let e = parse(&list).unwrap_err();
            assert!(e.contains(text), "{list:?}: {e}");
        }
        // Contradictory pairs are refused rather than resolved silently.
        assert!(parse(&["--credentials", "--no-credentials"]).is_err());
        assert!(parse(&["--oob", "--no-oob"]).is_err());
        // An empty selection is not a selection.
        assert!(parse(&["--only", " , "]).is_err());

        // A refused technique is switched off, not just recorded: --skip syn stops the SYN
        // engine even when --syn and --preset full asked for it.
        let (_, opts) = options(&args(&[
            "--preset",
            "full",
            "--syn",
            "--fast",
            "--skip",
            "tcp-syn,udp-probe",
        ]))
        .unwrap();
        let s = scan_settings(&opts).unwrap();
        assert!(
            !s.syn && !s.syn_adaptive && !s.udp,
            "skip did not switch them off"
        );
        // --only tcp-connect leaves no identification protocol enabled, so the detector is off.
        let (_, opts) = options(&args(&["--deep", "--only", "tcp-connect"])).unwrap();
        let s = scan_settings(&opts).unwrap();
        assert!(!s.services && !s.udp && !s.os_detect);
        assert!(!s.syn, "the SYN engine is an optional technique");
    }

    #[test]
    fn new_scan_options_parse() {
        let (_, opts) = options(&args(&[
            "--arp-sweep",
            "--adaptive-syn",
            "--adaptive-tcp",
            "--jarm",
            "--favicon",
            "--trace-method",
            "TCP",
            "--trace-port",
            "8443",
        ]))
        .unwrap();
        let s = scan_settings(&opts).unwrap();
        assert!(
            s.arp_sweep
                && s.syn_adaptive
                && s.tcp_adaptive
                && s.jarm
                && s.favicon
                && s.trace
                && s.safe
        );
        assert!(s.backoff, "the back-off is on unless --no-backoff is given");
        let (_, opts) = options(&args(&["--no-backoff", "--no-adaptive-tcp"])).unwrap();
        let off = scan_settings(&opts).unwrap();
        assert!(!off.backoff && !off.tcp_adaptive);
        let (_, opts) = options(&args(&[])).unwrap();
        assert!(scan_settings(&opts).unwrap().tcp_adaptive, "on by default");
        assert_eq!(s.trace_method, crate::trace::TraceMethod::Tcp);
        assert_eq!(s.trace_port, 8443);
        assert!(trace_method("ping").is_err());
        assert!(trace_port("502").unwrap_err().contains("OT or printer"));
        assert!(trace_port("9100").is_err());
        assert!(trace_port("0").is_err());
    }

    #[test]
    fn presets_set_the_base_and_explicit_options_win() {
        let o = |list: &[&str]| options(&args(list)).unwrap().1;
        // quick: the safe default scan.
        let s = scan_settings(&o(&["--preset", "quick"])).unwrap();
        assert!(s.safe && !s.services && s.workers == scan::Settings::default().workers);
        // office adds identification and stays in Safe Mode; --ports still wins.
        let s = scan_settings(&o(&["--preset", "office", "--ports", "22"])).unwrap();
        assert!(s.safe && s.services && s.os_detect && s.mac);
        assert_eq!(s.ports, "22");
        // full leaves Safe Mode, and --no-backoff or --workers still apply on top of it.
        let s =
            scan_settings(&o(&["--preset", "FULL", "--no-backoff", "--workers", "32"])).unwrap();
        assert!(!s.safe && s.jarm && s.syn && !s.backoff && s.workers == 32);
        // --fast on a safe preset leaves Safe Mode; machine settings come from the options.
        let s = scan_settings(&o(&["--preset", "quick", "--fast", "--interface", "eth0"])).unwrap();
        assert!(!s.safe && s.interface == "eth0");
        // Options no preset sets survive it: the MELSEC port stays excluded from generic probes.
        let s = scan_settings(&o(&[
            "--preset",
            "office",
            "--ot",
            "--ports",
            "80,5007",
            "--melsec-port",
            "5007",
            "--ipv6-discover",
            "--record",
            "scan.pcapng",
            "--early-stop",
            "--stream",
        ]))
        .unwrap();
        assert_eq!(s.melsec_port, 5007);
        assert!(s.ipv6_discover && s.record && s.early_stop && s.partial_events);
        assert_eq!(crate::plan::service_ports(&[80, 5007], &s), [80]);
        // plant is passive: the scan options refuse it and point to ot-listen.
        let e = scan_settings(&o(&["--preset", "plant"])).unwrap_err();
        assert!(e.contains("ot-listen"), "{e}");
        assert!(
            scan_settings(&o(&["--preset", "turbo"]))
                .unwrap_err()
                .contains("Unknown preset")
        );
        // No preset: the old defaults (all ports probed, one probe).
        let s = scan_settings(&o(&[])).unwrap();
        assert!(s.scan_nonresponders && s.probes == 1);
    }

    #[test]
    fn min_severity_defaults_to_info_and_rejects_unknown_names() {
        assert_eq!(
            min_severity(&BTreeMap::new()).unwrap(),
            risk::Severity::Info
        );
        let opts = BTreeMap::from([("min-severity".to_string(), "bogus".to_string())]);
        assert!(
            min_severity(&opts)
                .unwrap_err()
                .contains("Severity must be")
        );
    }

    #[test]
    fn a_preset_keeps_the_route_the_protocol_filter_and_the_profile() {
        let o = |list: &[&str]| options(&args(list)).unwrap().1;
        let s = scan_settings(&o(&[
            "--preset",
            "quick",
            "--protocols",
            "http",
            "--route",
            "socks5://10.0.0.5:1080",
            "--profile",
            "sneaky",
        ]))
        .unwrap();
        // A preset does not set these, so the typed values must survive it.
        assert_eq!(s.route, "socks5://10.0.0.5:1080");
        assert_eq!(s.protocols, ["http"]);
        // The profile is part of what was asked for and is re-applied to the preset's base.
        assert!(!s.safe, "sneaky lifts Safe Mode on top of the preset");
        assert_eq!(s.port_parallel, 1);
        // The route raises the ceiling to traverse, exactly as it does without a preset.
        assert_eq!(
            s.policy.resolve().ceiling,
            policy::Hazard::Traverse,
            "the route is a traversal even under a preset"
        );
        // A route that said observe-only is still refused before anything is sent.
        assert!(
            scan_settings(&o(&[
                "--preset",
                "quick",
                "--route",
                "socks5://10.0.0.5:1080",
                "--max-hazard",
                "observe",
            ]))
            .unwrap_err()
            .contains("traverse")
        );
    }

    #[test]
    fn snmp_credentials_need_the_credential_dial() {
        let o = |list: &[&str]| options(&args(list)).unwrap().1;
        // Asking for SNMP under a preset that forbids credentials is a contradiction, not a
        // silent skip: the error names the flag that changes the answer.
        let e =
            scan_settings(&o(&["--snmp-community", "public", "--policy", "strict"])).unwrap_err();
        assert!(e.contains("--credentials"), "{e}");
        // The standard preset allows credentialed reads, so the same option is accepted there.
        let s = scan_settings(&o(&["--snmp-community", "public"])).unwrap();
        assert!(s.snmp.is_some());
    }
}
