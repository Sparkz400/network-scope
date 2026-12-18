// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! "What would an attacker do with this?" — the vault audit (PLAN.md W12).
//!
//! The vault exists because the engagement is the best target map in the building. This module is
//! the other half of that sentence: it reads a stored scan the way an adversary would, and says
//! what each finding is worth and what the next move on it is. It is deliberately short on
//! generic advice ("patch your systems") and long on the specific thing that would happen next:
//! relay this SMB service to the controller, poison this name lookup, read this register block.
//!
//! Nothing here sends traffic or reads the network: it is an analysis of a snapshot the operator
//! already holds, which is why `vault audit` can run on an air-gapped machine.
use crate::{policy::Hazard, scan::Host, store::Snapshot};
use serde::Serialize;

/// What kind of opportunity a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// A directory controller or another authentication authority (tier 0).
    Tier0,
    /// An industrial endpoint: PLC, HMI, RTU, gateway.
    Ot,
    /// A service that answers authentication-related name lookups (LLMNR/NBT-NS/mDNS).
    CredentialHarvest,
    /// Interactive remote access (RDP, VNC, Telnet, SSH).
    RemoteAccess,
    /// A data store answering on its native port.
    DataStore,
    /// An exposed management or file-sharing service.
    Management,
    /// A network appliance or printer with a default-heavy interface.
    Appliance,
}

impl Kind {
    /// The weight used for ranking: what an attacker would trade for this.
    pub const fn weight(self) -> u32 {
        match self {
            Self::Tier0 => 100,
            Self::Ot => 95,
            Self::CredentialHarvest => 85,
            Self::RemoteAccess => 80,
            Self::DataStore => 70,
            Self::Management => 60,
            Self::Appliance => 40,
        }
    }
    pub const fn id(self) -> &'static str {
        match self {
            Self::Tier0 => "tier0",
            Self::Ot => "ot",
            Self::CredentialHarvest => "credential-harvest",
            Self::RemoteAccess => "remote-access",
            Self::DataStore => "data-store",
            Self::Management => "management",
            Self::Appliance => "appliance",
        }
    }
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Tier0 => "authentication authority",
            Self::Ot => "industrial endpoint",
            Self::CredentialHarvest => "credential-capture opportunity",
            Self::RemoteAccess => "interactive remote access",
            Self::DataStore => "data store",
            Self::Management => "management or file service",
            Self::Appliance => "appliance or printer",
        }
    }
}

/// One thing an attacker would use, and the move it enables.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub host: String,
    pub kind: Kind,
    /// The service as the evidence names it (`smb`, `rdp`, `modbus`, ...).
    pub service: String,
    /// The ports that produced it.
    pub ports: Vec<u16>,
    /// Why this is worth something.
    pub why: String,
    /// The next move, concretely.
    pub next: String,
    /// What the scan actually observed (so a reader can check the claim).
    pub evidence: Vec<String>,
    /// The hazard class the next move sits in: an audit never proposes a write without saying so.
    pub hazard: Hazard,
    pub weight: u32,
}

/// The ranked surface of one engagement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Surface {
    pub targets: String,
    pub hosts: usize,
    pub services: usize,
    /// Highest weight first, then by host for a stable order.
    pub findings: Vec<Finding>,
}

impl Surface {
    /// The finding an attacker would take first.
    pub fn first(&self) -> Option<&Finding> {
        self.findings.first()
    }
    /// A one-line headline for a report.
    pub fn summary(&self) -> String {
        if self.findings.is_empty() {
            return format!(
                "{} host(s), {} service(s): nothing an adversary would take first-hand",
                self.hosts, self.services
            );
        }
        let kinds = self
            .findings
            .iter()
            .map(|f| f.kind)
            .collect::<std::collections::BTreeSet<_>>();
        format!(
            "{} host(s), {} service(s), {} finding(s) across {} kind(s); first move: {} on {}",
            self.hosts,
            self.services,
            self.findings.len(),
            kinds.len(),
            self.findings[0].kind.id(),
            self.findings[0].host
        )
    }
    /// The text report a person reads.
    pub fn text(&self) -> String {
        let mut out = format!(
            "Attack surface of {} — {}\n\n",
            self.targets,
            self.summary()
        );
        for (i, f) in self.findings.iter().take(40).enumerate() {
            out.push_str(&format!(
                "{:2}. {}  {} ({})\n    why:  {}\n    next: {}\n    seen: {}\n",
                i + 1,
                f.host,
                f.kind.id(),
                f.service,
                f.why,
                f.next,
                f.evidence.join("; ")
            ));
        }
        if self.findings.len() > 40 {
            out.push_str(&format!(
                "\n… {} more finding(s) in the JSON export\n",
                self.findings.len() - 40
            ));
        }
        out
    }
}

/// Ports that make a host a tier-0 candidate, with the service name used in the finding.
pub(crate) const TIER0: &[(u16, &str)] = &[
    (88, "kerberos"),
    (389, "ldap"),
    (636, "ldaps"),
    (3268, "ldap-gc"),
    (3269, "ldaps-gc"),
];

/// Industrial protocols by port.
pub(crate) const OT: &[(u16, &str)] = &[
    (102, "s7"),
    (502, "modbus"),
    (2404, "iec-104"),
    (4840, "opcua"),
    (20000, "dnp3"),
    (44818, "enip"),
    (47808, "bacnet"),
    (10001, "omron-fins"),
    (5006, "mc"),
    (1962, "knx"),
];

/// Interactive remote access by port.
pub(crate) const REMOTE: &[(u16, &str)] = &[
    (3389, "rdp"),
    (5900, "vnc"),
    (23, "telnet"),
    (22, "ssh"),
    (5985, "winrm-http"),
    (5986, "winrm-https"),
];

/// Data stores by port.
pub(crate) const DATA: &[(u16, &str)] = &[
    (6379, "redis"),
    (27017, "mongodb"),
    (9200, "elasticsearch"),
    (11211, "memcached"),
    (3306, "mysql"),
    (5432, "postgresql"),
    (1433, "mssql"),
    (9042, "cassandra"),
    (5672, "amqp"),
];

/// Management and file sharing by port.
pub(crate) const MANAGEMENT: &[(u16, &str)] = &[
    (445, "smb"),
    (139, "netbios-ssn"),
    (135, "msrpc"),
    (161, "snmp"),
    (623, "ipmi"),
    (2049, "nfs"),
];

/// Appliances by port.
const APPLIANCE: &[(u16, &str)] = &[(9100, "jetdirect"), (631, "ipp"), (515, "lpd")];

/// Audits one snapshot. Pure: no I/O, no network.
pub fn audit(snapshot: &Snapshot) -> Surface {
    let mut findings = vec![];
    let mut services = 0usize;
    for host in &snapshot.hosts {
        if !host.responding && host.open.is_empty() && host.udp_open.is_empty() {
            continue;
        }
        services += host.open.len() + host.udp_open.len();
        // One directory controller is one finding, however many of its ports are open: an
        // attacker who reaches 88 or 389 has the same thing, not two.
        let tier0: Vec<(u16, &str)> = TIER0
            .iter()
            .filter(|(port, _)| host.open.contains(port))
            .copied()
            .collect();
        if !tier0.is_empty() {
            findings.push(tier0_finding(host, &tier0));
        }
        for (port, service) in OT {
            if host.open.contains(port) || host.udp_open.contains(port) {
                findings.push(ot_finding(host, *port, service));
            }
        }
        for (port, service) in REMOTE {
            if host.open.contains(port) {
                findings.push(remote_finding(host, *port, service));
            }
        }
        for (port, service) in DATA {
            if host.open.contains(port) || host.udp_open.contains(port) {
                findings.push(data_finding(host, *port, service));
            }
        }
        // SMB and NetBIOS session service are one finding: 445 supersedes 139.
        let mut management: Vec<(u16, &str)> = MANAGEMENT
            .iter()
            .filter(|(port, _)| host.open.contains(port) || host.udp_open.contains(port))
            .copied()
            .collect();
        if management.iter().any(|(port, _)| *port == 445) {
            management.retain(|(port, _)| *port != 139);
        }
        for (port, service) in management {
            findings.push(management_finding(host, port, service));
        }
        for (port, service) in APPLIANCE {
            if host.open.contains(port) {
                findings.push(appliance_finding(host, *port, service));
            }
        }
        if let Some(finding) = identity_finding(host) {
            findings.push(finding);
        }
    }
    // Passive observations are where credential capture lives: a host answering LLMNR, NBT-NS or
    // mDNS is what an attacker's responder answers instead of.
    for observation in &snapshot.observations {
        let Some(ip) = observation.ip else {
            continue;
        };
        let protocol = observation.protocol.to_lowercase();
        let (kind, service, why, next) = if protocol.contains("llmnr") || protocol.contains("nbt") {
            (
                Kind::CredentialHarvest,
                "llmnr/nbt-ns",
                "hosts ask for names in clear text and take the first answer",
                "answer the lookup with a poison responder and relay or crack the NTLMv2 hash it produces",
            )
        } else if protocol.contains("mdns") {
            (
                Kind::CredentialHarvest,
                "mdns",
                "service discovery answers are unauthenticated",
                "spoof a service record to make traffic come to you",
            )
        } else {
            continue;
        };
        findings.push(Finding {
            host: ip.to_string(),
            kind,
            service: service.into(),
            ports: vec![],
            why: why.into(),
            next: next.into(),
            evidence: vec![format!("passive {} observed", observation.protocol)],
            hazard: Hazard::Elicit,
            weight: kind.weight(),
        });
    }
    findings.sort_by(|a, b| {
        b.weight
            .cmp(&a.weight)
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.service.cmp(&b.service))
    });
    Surface {
        targets: snapshot.targets.clone(),
        hosts: snapshot.hosts.len(),
        services,
        findings,
    }
}

fn tier0_finding(host: &Host, tier0: &[(u16, &str)]) -> Finding {
    let mut evidence: Vec<String> = tier0
        .iter()
        .map(|(port, service)| format!("port {port} ({service}) open"))
        .collect();
    if host.open.contains(&445) {
        evidence.push("SMB also open: relay and coercion surface".into());
    }
    Finding {
        host: host.ip.to_string(),
        kind: Kind::Tier0,
        service: tier0[0].1.into(),
        ports: tier0.iter().map(|(port, _)| *port).collect(),
        why: "authenticating every account in the environment; whoever owns it owns the domain"
            .into(),
        next: if host.open.contains(&445) {
            "relay a coerced SMB authentication to this controller, or enumerate its LDAP anonymously"
                .into()
        } else {
            "enumerate LDAP anonymously, then request a Kerberos service ticket for a user with a weak password".into()
        },
        evidence,
        hazard: Hazard::Elicit,
        weight: Kind::Tier0.weight(),
    }
}

fn ot_finding(host: &Host, port: u16, service: &str) -> Finding {
    Finding {
        host: host.ip.to_string(),
        kind: Kind::Ot,
        service: service.into(),
        ports: vec![port],
        why: "the process talks to it; a read is an observation, a write is an outage".into(),
        next: format!(
            "read its identity and configuration read-only ({service} identification), then diff the \
             program or register blocks against a baseline to find drift"
        ),
        evidence: vec![format!("port {port} ({service}) open")],
        hazard: Hazard::OtRead,
        weight: Kind::Ot.weight(),
    }
}

fn remote_finding(host: &Host, port: u16, service: &str) -> Finding {
    let (why, next) = match service {
        "rdp" => (
            "an interactive Windows session is one credential away",
            "test the credentials the engagement already holds, from inside the lockout policy",
        ),
        "vnc" => (
            "VNC often has no authentication or a shared password",
            "check for an unauthenticated handshake before anything else",
        ),
        "telnet" => (
            "the session is cleartext, including the password",
            "capture the first login attempt on the path and read the credentials off it",
        ),
        "ssh" => (
            "an interactive shell on a network device or server",
            "check the offered host keys and authentication methods, then try the engagement's keys",
        ),
        _ => (
            "remote management reachable from the scanned network",
            "check whether the endpoint trusts the network instead of the caller",
        ),
    };
    Finding {
        host: host.ip.to_string(),
        kind: Kind::RemoteAccess,
        service: service.into(),
        ports: vec![port],
        why: why.into(),
        next: next.into(),
        evidence: vec![format!("port {port} ({service}) open")],
        hazard: Hazard::Elicit,
        weight: Kind::RemoteAccess.weight(),
    }
}

fn data_finding(host: &Host, port: u16, service: &str) -> Finding {
    Finding {
        host: host.ip.to_string(),
        kind: Kind::DataStore,
        service: service.into(),
        ports: vec![port],
        why: "a data store exposed to the scanned network is usually the actual objective".into(),
        next: format!(
            "check whether {service} answers without authentication before anything else"
        ),
        evidence: vec![format!("port {port} ({service}) open")],
        hazard: Hazard::Observe,
        weight: Kind::DataStore.weight(),
    }
}

fn management_finding(host: &Host, port: u16, service: &str) -> Finding {
    let next = match service {
        "smb" => "check signing and dialect: an unsigned SMB2 service is a relay target",
        "snmp" => "try the default community strings, read-only",
        "ipmi" => "read the BMC identity; IPMI 2.0 cipher zero is a password bypass",
        "nfs" => "list the exports and check whether they are world-readable",
        _ => "enumerate the service's unauthenticated information",
    };
    Finding {
        host: host.ip.to_string(),
        kind: Kind::Management,
        service: service.into(),
        ports: vec![port],
        why: "management services are how an attacker moves from one host to the next".into(),
        next: next.into(),
        evidence: vec![format!("port {port} ({service}) open")],
        hazard: Hazard::Elicit,
        weight: Kind::Management.weight(),
    }
}

fn appliance_finding(host: &Host, port: u16, service: &str) -> Finding {
    Finding {
        host: host.ip.to_string(),
        kind: Kind::Appliance,
        service: service.into(),
        ports: vec![port],
        why: "appliances and printers are rarely patched and often hold credentials".into(),
        next:
            "read the device's identity and firmware version, then look for the default interface"
                .into(),
        evidence: vec![format!("port {port} ({service}) open")],
        hazard: Hazard::Elicit,
        weight: Kind::Appliance.weight(),
    }
}

/// An identity the scan already lifted (an operating system, a banner) is a shortcut, not a
/// finding of its own — unless it reveals a domain membership, which is.
fn identity_finding(host: &Host) -> Option<Finding> {
    let domain = host
        .identity
        .iter()
        .find(|(k, _)| {
            let k = k.to_lowercase();
            k.contains("domain") || k.contains("realm") || k.contains("workgroup")
        })
        // The key and value came from the device (a banner, an NTLM field). The report is a line-
        // oriented sink, so a control character here could reorder or forge a line.
        .map(|(k, v)| format!("{}={}", crate::text::escape(k), crate::text::escape(v)))?;
    Some(Finding {
        host: host.ip.to_string(),
        kind: Kind::Tier0,
        service: "identity".into(),
        ports: vec![],
        why: format!("the host declares {domain}: it participates in an authentication domain"),
        next: "map the domain's controllers and its Kerberos-usable accounts from this seed".into(),
        evidence: vec![domain],
        hazard: Hazard::Observe,
        weight: Kind::Tier0.weight() - 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::Settings;
    use std::net::{IpAddr, Ipv4Addr};

    fn host(ip: u8, open: Vec<u16>) -> Host {
        Host {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, ip)),
            responding: true,
            ping: Some(1),
            ttl: Some(64),
            hostname: String::new(),
            mac: String::new(),
            open,
            closed: 0,
            unanswered: 0,
            errors: vec![],
            ports_checked: true,
            identity: Default::default(),
            udp_open: vec![],
            trace: vec![],
        }
    }

    fn snapshot(hosts: Vec<Host>) -> Snapshot {
        Snapshot {
            targets: "10.0.0.0/24".into(),
            complete: true,
            settings: Settings::default(),
            hosts,
            observations: vec![],
            notes: Default::default(),
            sent: vec![],
        }
    }

    #[test]
    fn a_controller_outranks_everything_else() {
        let surface = audit(&snapshot(vec![
            host(5, vec![3389]),
            host(10, vec![88, 389, 445]),
            host(20, vec![9100]),
        ]));
        // The controller is two findings: the tier-0 role, and its SMB service as a relay target.
        assert_eq!(surface.findings.len(), 4);
        assert_eq!(surface.findings[0].kind, Kind::Tier0);
        assert_eq!(surface.findings.last().unwrap().kind, Kind::Appliance);
        assert_eq!(surface.findings[0].host, "10.0.0.10");
        assert!(surface.summary().contains("first move: tier0"));
        assert!(surface.text().contains("why:"));
    }

    #[test]
    fn an_ot_port_is_ranked_above_remote_access_and_says_read_only() {
        let surface = audit(&snapshot(vec![host(7, vec![502, 3389])]));
        let ot = surface
            .findings
            .iter()
            .find(|f| f.kind == Kind::Ot)
            .expect("modbus is an OT finding");
        assert_eq!(ot.hazard, Hazard::OtRead);
        assert!(ot.next.contains("read-only"), "{}", ot.next);
    }

    #[test]
    fn an_unsigned_smb_service_names_the_relay() {
        let surface = audit(&snapshot(vec![host(3, vec![445])]));
        let smb = surface
            .findings
            .iter()
            .find(|f| f.service == "smb")
            .expect("smb finding");
        assert!(smb.next.contains("signing"), "{}", smb.next);
        assert_eq!(smb.kind, Kind::Management);
    }

    #[test]
    fn a_passive_name_lookup_becomes_a_credential_finding() {
        let mut snap = snapshot(vec![host(9, vec![])]);
        snap.observations = vec![crate::passive::Observation {
            protocol: "LLMNR".into(),
            mac: String::new(),
            ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))),
            fields: Default::default(),
        }];
        let surface = audit(&snap);
        let harvest = surface
            .findings
            .iter()
            .find(|f| f.kind == Kind::CredentialHarvest)
            .expect("llmnr finding");
        assert!(harvest.next.contains("poison"), "{}", harvest.next);
        assert_eq!(harvest.hazard, Hazard::Elicit);
    }

    #[test]
    fn a_domain_identity_is_a_tier0_seed() {
        let mut h = host(11, vec![]);
        h.identity.insert("smb.domain".into(), "ACME".into());
        let surface = audit(&snapshot(vec![h]));
        let seed = surface
            .findings
            .iter()
            .find(|f| f.service == "identity")
            .expect("identity finding");
        assert_eq!(seed.kind, Kind::Tier0);
        assert!(seed.evidence[0].contains("ACME"));
    }

    #[test]
    fn a_quiet_subnet_says_so_instead_of_inventing_a_finding() {
        let surface = audit(&snapshot(vec![host(12, vec![])]));
        assert!(surface.findings.is_empty());
        assert!(
            surface
                .summary()
                .contains("nothing an adversary would take")
        );
        assert!(surface.first().is_none());
    }

    #[test]
    fn the_ranking_is_deterministic_for_equal_weights() {
        let a = audit(&snapshot(vec![host(2, vec![3389]), host(1, vec![3389])]));
        let b = audit(&snapshot(vec![host(1, vec![3389]), host(2, vec![3389])]));
        assert_eq!(a.findings, b.findings);
        assert_eq!(a.findings[0].host, "10.0.0.1");
    }
}
