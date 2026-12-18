// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Policy: hazard classes, the technique registry, and the dials that decide what a run may
//! do (PLAN.md W1).
//!
//! The rule this module exists to keep is **hazard is a dial, not a wall** (PLAN.md P3): a
//! policy never silently drops work. Every technique is either enabled or refused with a typed
//! [`Denial`] that names the flag which would enable it, so a scan can explain itself and a log
//! can record what was declined.
//!
//! Three things resolve into an [`Effective`] policy:
//!
//! - **Ceiling.** `--policy strict|standard|lab|yolo` picks a ceiling; `--max-hazard` overrides
//!   it. A technique whose [`Hazard`] ranks above the ceiling is refused, not skipped.
//! - **Selection.** `--only` and `--skip` narrow the set by technique id. `--only` wins over
//!   `--skip` only in the sense that a technique in neither set is off; a technique in both is
//!   refused with [`Denial::Skipped`].
//! - **Preset defaults.** Credentials, out-of-band interaction and cleanup policy come from the
//!   preset and are overridden by an explicit flag.
//!
//! **OT is separate, not higher.** [`Hazard::OtRead`] ranks with [`Hazard::Observe`]: industrial
//! identification and content reads are read-only, so `--max-hazard observe` does not disable
//! them. OT writes are not a hazard class at all — they are unrepresentable (see
//! [`crate::ot::readonly`]).
//!
//! Standalone commands (`wol`, `dcp`) use the same registry so their packets appear in the dry
//! run and the sent log under one id space, but an explicit command is the user's consent for
//! that one technique; the scan ceiling does not apply to it.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// How much a technique can disturb the target or the observer. Ordered by [`Hazard::rank`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Hazard {
    /// Read-only, no authentication boundary crossed, no state change.
    Observe,
    /// Requests that may make the target act or log, including failed authentication and
    /// attacker-controlled payloads, but which change nothing durable.
    Elicit,
    /// Uses a foothold or a transport to reach a network the scanner cannot reach directly.
    Traverse,
    /// Requests with a durable side effect on the target application.
    Mutate,
    /// Industrial identification and content reads. Read-only by construction; ranks with
    /// [`Hazard::Observe`].
    OtRead,
}

impl Hazard {
    /// The stable identifier used in output and on the command line.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Elicit => "elicit",
            Self::Traverse => "traverse",
            Self::Mutate => "mutate",
            Self::OtRead => "ot-read",
        }
    }
    /// Every hazard, least to most disruptive by rank.
    pub const ALL: [Self; 5] = [
        Self::Observe,
        Self::Elicit,
        Self::Traverse,
        Self::Mutate,
        Self::OtRead,
    ];
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        Self::ALL.into_iter().find(|h| h.id() == text)
    }
    /// Rank for the ceiling test. `OtRead` shares `Observe`'s rank on purpose: a read-only
    /// industrial request is not more disruptive than a banner grab, and a strict policy must
    /// still be able to identify a PLC.
    pub const fn rank(self) -> u8 {
        match self {
            Self::Observe | Self::OtRead => 0,
            Self::Elicit => 1,
            Self::Traverse => 2,
            Self::Mutate => 3,
        }
    }
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Observe => "read-only, no state change",
            Self::Elicit => "may make the target act or log, no durable change",
            Self::Traverse => "reaches a network through a foothold or proxy",
            Self::Mutate => "durable change to the target application",
            Self::OtRead => "read-only industrial identification or content read",
        }
    }
}

/// The named ceiling presets. `--max-hazard` overrides whichever is chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyPreset {
    /// Observe only. Safe Mode is forced on.
    Strict,
    /// Observe and elicit. The default: today's behaviour.
    #[default]
    Standard,
    /// Everything including mutation, with cleanup attempted.
    Lab,
    /// Everything, cleanup logged rather than attempted. Still planned, permitted and logged.
    Yolo,
}

impl PolicyPreset {
    pub const ALL: [Self; 4] = [Self::Strict, Self::Standard, Self::Lab, Self::Yolo];
    pub const fn id(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Standard => "standard",
            Self::Lab => "lab",
            Self::Yolo => "yolo",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        Self::ALL.into_iter().find(|p| p.id() == text)
    }
    pub const fn ceiling(self) -> Hazard {
        match self {
            Self::Strict => Hazard::Observe,
            Self::Standard => Hazard::Elicit,
            Self::Lab | Self::Yolo => Hazard::Mutate,
        }
    }
    pub const fn credentials(self) -> bool {
        !matches!(self, Self::Strict)
    }
    pub const fn oob(self) -> bool {
        matches!(self, Self::Lab | Self::Yolo)
    }
    pub const fn cleanup(self) -> Cleanup {
        match self {
            Self::Yolo => Cleanup::Never,
            Self::Strict | Self::Standard | Self::Lab => Cleanup::Always,
        }
    }
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Strict => "observe only; Safe Mode forced",
            Self::Standard => "observe and elicit; the default",
            Self::Lab => "everything, cleanup attempted",
            Self::Yolo => "everything, cleanup logged only",
        }
    }
}

/// What happens to the clean-up of a mutating action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Cleanup {
    /// Always attempt, even after a failure.
    #[default]
    Always,
    /// Attempt only when the action reported a failure.
    OnFailure,
    /// Record the intended cleanup, do not run it.
    Never,
}

impl Cleanup {
    pub const ALL: [Self; 3] = [Self::Always, Self::OnFailure, Self::Never];
    pub const fn id(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::OnFailure => "on-failure",
            Self::Never => "never",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        Self::ALL.into_iter().find(|c| c.id() == text)
    }
}

/// What a technique does, for grouping and for `policy show`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Discovery,
    Identification,
    /// Crossing a network boundary: a pivot, a tunnel, a relay.
    Transport,
    Industrial,
    Plugin,
}

impl Category {
    pub const ALL: [Self; 5] = [
        Self::Discovery,
        Self::Identification,
        Self::Transport,
        Self::Industrial,
        Self::Plugin,
    ];
    pub const fn id(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::Identification => "identification",
            Self::Transport => "transport",
            Self::Industrial => "industrial",
            Self::Plugin => "plugin",
        }
    }
}

/// A technique: one thing the scanner can do to a target, as selected by `--only`/`--skip` and
/// bounded by the hazard ceiling. Ids are stable and appear in the dry run, JSON and the ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Technique {
    /// The operating system's neighbour lookup (ARP/NDP).
    ArpLookup,
    /// The active ARP sweep through a capture interface.
    ArpSweep,
    /// ICMP echo (ping).
    IcmpEcho,
    /// ICMPv6 echo to `ff02::1` and the neighbour cache.
    Ipv6Discovery,
    /// A TCP connection attempt through the operating system.
    TcpConnect,
    /// A raw SYN from the SYN engine.
    TcpSyn,
    /// A UDP datagram to a known service port.
    UdpProbe,
    /// A traceroute probe with increasing TTL.
    Traceroute,
    /// A DHCPDISCOVER broadcast (`--dhcp-discover`).
    DhcpDiscover,
    /// A payload from the probe database over TCP.
    ServiceProbe,
    /// HTTP requests (title, headers, technology).
    Http,
    /// TLS handshakes: certificate, versions, cipher suites, JA3S.
    Tls,
    /// The SSH identification string and key exchange init.
    Ssh,
    /// SMB negotiate (and, outside Safe Mode, an unauthenticated session setup).
    Smb,
    /// RDP negotiation.
    Rdp,
    /// LDAP root DSE and anonymous bind.
    Ldap,
    /// Read-only SNMP with user-supplied credentials.
    Snmp,
    /// Reverse DNS through the system resolver.
    Dns,
    /// JARM-style TLS fingerprinting (ten extra ClientHellos).
    Jarm,
    /// The Shodan-compatible favicon hash.
    Favicon,
    /// OS, manufacturer and device-type guessing from what identification returned.
    OsIdent,
    /// Read-only industrial identification (Modbus, S7, EtherNet/IP, BACnet, OPC UA, ...).
    OtIdentify,
    /// A read-only industrial content read: a Modbus register or coil window (`ot-read`).
    OtContentRead,
    /// The read-only Profinet DCP Identify frame.
    DcpIdentify,
    /// Wake-on-LAN. Standalone: only ever sent on explicit request.
    Wol,
    /// A per-host Rhai script from the sandbox.
    Script,
    /// A connection carried through a pivoting proxy (`--route`): a SOCKS5 CONNECT chain.
    SocksPivot,
    /// An authenticated LDAP bind with a credential. `Elicit`: a guess that a server answers,
    /// never a mutation.
    LdapBind,
    /// An authenticated SMB login (NTLMv2 session setup). `Elicit`, like every credential guess.
    SmbLogin,
    /// A Kerberos AS-REQ without pre-authentication, to tell a roastable principal from an existing
    /// one. `Elicit`: a guess that the KDC answers, never a mutation, and no hash is kept (D6).
    KerberosAs,
    /// An HTTP write with a durable side effect (a PUT or DELETE), with a cleanup plan. `Mutate`:
    /// the only web technique that needs `lab` or `yolo`, and the one that must say what it left
    /// behind.
    WebWrite,
    /// A notification to an operator-configured sink (webhook or syslog). `Observe`: it carries
    /// findings off the machine and never touches a scan target, but it is still a send and goes
    /// through the kernel.
    Notify,
}

impl Technique {
    pub const ALL: [Self; 32] = [
        Self::ArpLookup,
        Self::ArpSweep,
        Self::IcmpEcho,
        Self::Ipv6Discovery,
        Self::TcpConnect,
        Self::TcpSyn,
        Self::UdpProbe,
        Self::Traceroute,
        Self::DhcpDiscover,
        Self::ServiceProbe,
        Self::Http,
        Self::Tls,
        Self::Ssh,
        Self::Smb,
        Self::Rdp,
        Self::Ldap,
        Self::Snmp,
        Self::Dns,
        Self::Jarm,
        Self::Favicon,
        Self::OsIdent,
        Self::OtIdentify,
        Self::OtContentRead,
        Self::DcpIdentify,
        Self::Wol,
        Self::Script,
        Self::SocksPivot,
        Self::LdapBind,
        Self::SmbLogin,
        Self::KerberosAs,
        Self::WebWrite,
        Self::Notify,
    ];
    pub const fn id(self) -> &'static str {
        match self {
            Self::ArpLookup => "arp-lookup",
            Self::ArpSweep => "arp-sweep",
            Self::IcmpEcho => "icmp-echo",
            Self::Ipv6Discovery => "ipv6-discovery",
            Self::TcpConnect => "tcp-connect",
            Self::TcpSyn => "tcp-syn",
            Self::UdpProbe => "udp-probe",
            Self::Traceroute => "traceroute",
            Self::DhcpDiscover => "dhcp-discover",
            Self::ServiceProbe => "service-probe",
            Self::Http => "http",
            Self::Tls => "tls",
            Self::Ssh => "ssh",
            Self::Smb => "smb",
            Self::Rdp => "rdp",
            Self::Ldap => "ldap",
            Self::Snmp => "snmp",
            Self::Dns => "dns",
            Self::Jarm => "jarm",
            Self::Favicon => "favicon",
            Self::OsIdent => "os-ident",
            Self::OtIdentify => "ot-identify",
            Self::OtContentRead => "ot-content-read",
            Self::DcpIdentify => "dcp-identify",
            Self::Wol => "wol",
            Self::Script => "script",
            Self::SocksPivot => "socks-pivot",
            Self::LdapBind => "ldap-bind",
            Self::SmbLogin => "smb-login",
            Self::KerberosAs => "kerberos-as",
            Self::WebWrite => "web-write",
            Self::Notify => "notify",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        Self::ALL.into_iter().find(|t| t.id() == text)
    }
    pub const fn hazard(self) -> Hazard {
        match self {
            Self::OtIdentify | Self::OtContentRead | Self::DcpIdentify => Hazard::OtRead,
            // A wake-on-LAN packet powers a device on: a durable state change.
            Self::Wol => Hazard::Mutate,
            // An HTTP write has a durable side effect on the application.
            Self::WebWrite => Hazard::Mutate,
            Self::Notify => Hazard::Observe,
            // Everything the scan sends today crosses no authentication boundary and changes
            // nothing. Credentialed identification (SNMP, authenticated checks) is still
            // read-only: it observes, it does not elicit.
            Self::ArpLookup
            | Self::ArpSweep
            | Self::IcmpEcho
            | Self::Ipv6Discovery
            | Self::TcpConnect
            | Self::TcpSyn
            | Self::UdpProbe
            | Self::Traceroute
            | Self::DhcpDiscover
            | Self::ServiceProbe
            | Self::Http
            | Self::Tls
            | Self::Ssh
            | Self::Smb
            | Self::Rdp
            | Self::Ldap
            | Self::Snmp
            | Self::Dns
            | Self::Jarm
            | Self::Favicon
            | Self::OsIdent
            | Self::Script => Hazard::Observe,
            // A pivot crosses a trust boundary: the scanner reaches a network it was not placed in.
            Self::SocksPivot => Hazard::Traverse,
            Self::LdapBind | Self::SmbLogin | Self::KerberosAs => Hazard::Elicit,
        }
    }
    pub const fn category(self) -> Category {
        match self {
            Self::ArpLookup
            | Self::ArpSweep
            | Self::IcmpEcho
            | Self::Ipv6Discovery
            | Self::TcpConnect
            | Self::TcpSyn
            | Self::UdpProbe
            | Self::Traceroute
            | Self::DhcpDiscover => Category::Discovery,
            Self::ServiceProbe
            | Self::Http
            | Self::Tls
            | Self::Ssh
            | Self::Smb
            | Self::Rdp
            | Self::Ldap
            | Self::Snmp
            | Self::Dns
            | Self::Jarm
            | Self::Favicon
            | Self::OsIdent => Category::Identification,
            Self::OtIdentify | Self::OtContentRead | Self::DcpIdentify => Category::Industrial,
            Self::SocksPivot => Category::Transport,
            Self::WebWrite => Category::Transport,
            Self::Notify => Category::Transport,
            Self::LdapBind | Self::SmbLogin | Self::KerberosAs => Category::Identification,
            Self::Wol | Self::Script => Category::Plugin,
        }
    }
    /// True for a technique that is only ever sent by an explicit command, never composed by a
    /// scan. An explicit invocation is the user's consent for that one technique.
    pub const fn standalone(self) -> bool {
        // Only ever sent by an explicit command: an explicit command is its own consent, so these
        // are not composed by a scan and are not gated by the preset's ceiling.
        matches!(
            self,
            Self::Wol
                | Self::DcpIdentify
                | Self::OtContentRead
                | Self::SocksPivot
                | Self::KerberosAs
        )
    }
    pub const fn description(self) -> &'static str {
        match self {
            Self::ArpLookup => "neighbour lookup through the operating system",
            Self::ArpSweep => "ARP sweep through a capture interface",
            Self::IcmpEcho => "ICMP echo request",
            Self::Ipv6Discovery => "ICMPv6 echo to the all-nodes group and the neighbour cache",
            Self::TcpConnect => "TCP connect scan",
            Self::TcpSyn => "raw SYN scan",
            Self::UdpProbe => "UDP probe",
            Self::Traceroute => "traceroute probe",
            Self::DhcpDiscover => "DHCPDISCOVER broadcast",
            Self::ServiceProbe => "probe from the probe database",
            Self::Http => "HTTP request",
            Self::Tls => "TLS handshake",
            Self::Ssh => "SSH identification exchange",
            Self::Smb => "SMB negotiate",
            Self::Rdp => "RDP negotiation",
            Self::Ldap => "LDAP root DSE or anonymous bind",
            Self::Snmp => "read-only SNMP request",
            Self::Dns => "reverse DNS lookup",
            Self::Jarm => "JARM TLS fingerprint",
            Self::Favicon => "favicon hash",
            Self::OsIdent => "OS and device type inference",
            Self::OtIdentify => "read-only industrial identification",
            Self::OtContentRead => "read-only Modbus register or coil window",
            Self::DcpIdentify => "Profinet DCP Identify",
            Self::Wol => "Wake-on-LAN magic packet",
            Self::Script => "per-host Rhai script",
            Self::SocksPivot => "connection through a pivoting SOCKS5 proxy",
            Self::LdapBind => "authenticated bind with a credential",
            Self::SmbLogin => "authenticated SMB login (NTLMv2)",
            Self::KerberosAs => {
                "Kerberos AS-REQ without pre-authentication (roastable-account detection)"
            }
            Self::WebWrite => "HTTP write with a durable side effect and a cleanup plan",
            Self::Notify => "notification to an operator-configured sink (webhook or syslog)",
        }
    }
    /// True when the technique puts a credential (or a value derived from one) on the wire.
    ///
    /// The `--credentials`/`--no-credentials` dial is not decoration: a run that forbids
    /// credentialed techniques must refuse these before the first packet, not trust every call
    /// site to remember. [`Effective::allows`] enforces it.
    pub const fn needs_credentials(self) -> bool {
        matches!(
            self,
            Self::LdapBind | Self::SmbLogin | Self::KerberosAs | Self::Snmp
        )
    }
    /// The technique a transmitted packet of this kind belongs to. Several kinds share one
    /// technique (TLS, SSH and SMB all begin with a TCP connect), so the mapping is many-to-one.
    pub const fn of_packet(kind: crate::sendlog::PacketKind) -> Self {
        use crate::sendlog::PacketKind as K;
        match kind {
            // An authenticated bind is an active guess with a credential: `Elicit`, never
            // `Observe`, and never composed by a scan (only `auth-check` sends one).
            K::AuthBind => Self::LdapBind,
            K::IcmpEcho => Self::IcmpEcho,
            K::ArpRequest => Self::ArpSweep,
            K::NeighborLookup => Self::ArpLookup,
            K::TcpConnect => Self::TcpConnect,
            K::TcpSyn => Self::TcpSyn,
            K::UdpProbe => Self::UdpProbe,
            K::ServiceProbe => Self::ServiceProbe,
            K::HttpRequest => Self::Http,
            K::TlsClientHello => Self::Tls,
            K::SmbNegotiate => Self::Smb,
            K::RdpNegotiate => Self::Rdp,
            K::SshBanner => Self::Ssh,
            K::OtRequest => Self::OtIdentify,
            K::DcpIdentify => Self::DcpIdentify,
            K::Traceroute => Self::Traceroute,
            K::DhcpDiscover => Self::DhcpDiscover,
            K::Ipv6Echo => Self::Ipv6Discovery,
            K::SnmpRequest => Self::Snmp,
            K::DnsLookup => Self::Dns,
            K::WakeOnLan => Self::Wol,
        }
    }
}

/// Why a technique is not allowed. Every denial names the flag that would allow it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    /// `--skip` named it.
    Skipped,
    /// `--only` was given and did not name it.
    NotSelected,
    /// Its hazard ranks above the ceiling.
    HazardCeiling,
    /// It needs credentials and the policy does not allow them.
    CredentialsRequired,
    /// It needs the out-of-band listener and the policy does not allow it.
    OobDisabled,
}

impl Denial {
    pub const fn id(self) -> &'static str {
        match self {
            Self::Skipped => "skipped",
            Self::NotSelected => "not-selected",
            Self::HazardCeiling => "hazard-ceiling",
            Self::CredentialsRequired => "credentials-required",
            Self::OobDisabled => "oob-disabled",
        }
    }
    /// A one-line explanation, naming the dial that would change the answer.
    pub fn explain(self, technique: Technique, ceiling: Hazard) -> String {
        match self {
            Self::Skipped => format!("{} is listed in --skip", technique.id()),
            Self::NotSelected => format!("{} is not listed in --only", technique.id()),
            Self::HazardCeiling => format!(
                "{} is {} ({}), above the {} ceiling; raise it with --max-hazard {}",
                technique.id(),
                technique.hazard().id(),
                technique.hazard().describe(),
                ceiling.id(),
                technique.hazard().id()
            ),
            Self::CredentialsRequired => format!(
                "{} needs credentials; allow them with --policy lab or --credentials",
                technique.id()
            ),
            Self::OobDisabled => format!(
                "{} needs the out-of-band listener; enable it with --oob",
                technique.id()
            ),
        }
    }
}

/// The dials as the user set them. Serialised as part of a scan's settings, so a saved scan says
/// which policy produced it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub preset: PolicyPreset,
    /// `--max-hazard`; overrides the preset's ceiling. `None`: use the preset's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_hazard: Option<Hazard>,
    /// `--only`: technique ids. Empty means "every technique the ceiling allows".
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub only: Vec<Technique>,
    /// `--skip`: technique ids.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skip: Vec<Technique>,
    /// `--credentials`/`--no-credentials`; `None`: use the preset's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credentials: Option<bool>,
    /// `--oob`/`--no-oob`; `None`: use the preset's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oob: Option<bool>,
    /// `--cleanup`; `None`: use the preset's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleanup: Option<Cleanup>,
}

impl Policy {
    /// The [`Effective`] policy this resolves to.
    pub fn resolve(&self) -> Effective {
        Effective {
            preset: self.preset,
            ceiling: self.max_hazard.unwrap_or_else(|| self.preset.ceiling()),
            only: self.only.iter().copied().collect(),
            skip: self.skip.iter().copied().collect(),
            credentials: self
                .credentials
                .unwrap_or_else(|| self.preset.credentials()),
            oob: self.oob.unwrap_or_else(|| self.preset.oob()),
            cleanup: self.cleanup.unwrap_or_else(|| self.preset.cleanup()),
        }
    }
}

/// The resolved policy: what a run will actually do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Effective {
    pub preset: PolicyPreset,
    pub ceiling: Hazard,
    pub only: BTreeSet<Technique>,
    pub skip: BTreeSet<Technique>,
    pub credentials: bool,
    pub oob: bool,
    pub cleanup: Cleanup,
}

impl Default for Effective {
    fn default() -> Self {
        Policy::default().resolve()
    }
}

impl Effective {
    /// Whether a technique may be composed into a scan, and if not, why. `--skip` beats
    /// `--only`: a technique named in both is refused rather than silently run.
    pub fn allows(&self, technique: Technique) -> Result<(), Denial> {
        if self.skip.contains(&technique) {
            return Err(Denial::Skipped);
        }
        if !self.only.is_empty() && !self.only.contains(&technique) {
            return Err(Denial::NotSelected);
        }
        if technique.hazard().rank() > self.ceiling.rank() {
            return Err(Denial::HazardCeiling);
        }
        if technique.needs_credentials() && !self.credentials {
            return Err(Denial::CredentialsRequired);
        }
        Ok(())
    }
    /// Whether a technique the user named on the command line may run. An explicit command is
    /// its own consent, so the scan ceiling does not apply — `wol MAC` works under
    /// `--policy strict`. An explicit `--skip` still refuses it, because that is the user
    /// contradicting themselves and the answer must be visible rather than silent.
    pub fn allows_explicit(&self, technique: Technique) -> Result<(), Denial> {
        if self.skip.contains(&technique) {
            return Err(Denial::Skipped);
        }
        if technique.needs_credentials() && !self.credentials {
            return Err(Denial::CredentialsRequired);
        }
        Ok(())
    }
    /// The techniques this policy allows, in registry order.
    pub fn enabled(&self) -> Vec<Technique> {
        Technique::ALL
            .into_iter()
            .filter(|t| self.allows(*t).is_ok())
            .collect()
    }
    /// Every technique with its answer, for `policy show` and for the dry run's notes.
    pub fn explain(&self) -> Vec<(Technique, Result<(), String>)> {
        Technique::ALL
            .into_iter()
            .map(|t| {
                let verdict = self.allows(t).map_err(|d| d.explain(t, self.ceiling));
                (t, verdict)
            })
            .collect()
    }
    /// Safe Mode follows from the ceiling: an observe-only run cannot use the features Safe Mode
    /// turns off anyway, so forcing it on keeps the two consistent instead of contradictory.
    pub const fn forces_safe_mode(&self) -> bool {
        self.ceiling.rank() == Hazard::Observe.rank()
    }
    /// Disable the coarse feature groups this policy refuses, so `--skip syn` (or an `--only`
    /// list without it) really stops the SYN engine instead of only being recorded.
    ///
    /// The identification protocols inside the service detector (HTTP, TLS, SSH, SMB, RDP, LDAP,
    /// probe-database payloads) still share one switch: they are turned off only when every one
    /// of them is refused, because per-protocol selection needs the per-technique flags that
    /// land with the web and authenticated-check planes. `policy show` is the record of what was
    /// decided either way.
    pub fn apply_to(&self, s: &mut crate::scan::Settings) {
        let on = |t: Technique| self.allows(t).is_ok();
        if !on(Technique::TcpSyn) {
            s.syn = false;
            s.syn_adaptive = false;
        }
        if !on(Technique::ArpSweep) {
            s.arp_sweep = false;
        }
        if !on(Technique::Traceroute) {
            s.trace = false;
        }
        if !on(Technique::Jarm) {
            s.jarm = false;
        }
        if !on(Technique::Favicon) {
            s.favicon = false;
        }
        if !on(Technique::UdpProbe) {
            s.udp = false;
        }
        // No ICMP: the scan falls back to TCP alone (which is exactly what `--tcp-only` means),
        // rather than sending a ping the operator switched off.
        if !on(Technique::IcmpEcho) {
            s.tcp_only = true;
        }
        if !on(Technique::OtIdentify) {
            s.ot = false;
        }
        if !on(Technique::Ipv6Discovery) {
            s.ipv6_discover = false;
        }
        if !on(Technique::Snmp) {
            s.snmp = None;
            s.snmp_ref = None;
            s.snmp_unresolved = None;
        }
        if !on(Technique::Dns) {
            s.dns = false;
        }
        if !on(Technique::Script) {
            s.scripts.clear();
        }
        if !on(Technique::OsIdent) {
            s.os_detect = false;
        }
        let identification = [
            Technique::ServiceProbe,
            Technique::Http,
            Technique::Tls,
            Technique::Ssh,
            Technique::Smb,
            Technique::Rdp,
            Technique::Ldap,
        ];
        if !identification.into_iter().any(on) {
            s.services = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_and_are_unique() {
        let mut seen = BTreeSet::new();
        for h in Hazard::ALL {
            assert_eq!(Hazard::parse(h.id()), Some(h));
            assert!(seen.insert(h.id()), "duplicate hazard id {}", h.id());
        }
        let mut seen = BTreeSet::new();
        for p in PolicyPreset::ALL {
            assert_eq!(PolicyPreset::parse(p.id()), Some(p));
            assert!(seen.insert(p.id()), "duplicate preset id {}", p.id());
        }
        let mut seen = BTreeSet::new();
        for t in Technique::ALL {
            assert_eq!(Technique::parse(t.id()), Some(t));
            assert!(seen.insert(t.id()), "duplicate technique id {}", t.id());
            assert!(!t.description().is_empty());
        }
        assert_eq!(Hazard::parse("OBSERVE"), None);
        assert_eq!(Technique::parse("no-such-thing"), None);
    }

    #[test]
    fn every_packet_kind_belongs_to_a_technique() {
        for kind in crate::sendlog::PacketKind::ALL {
            let t = Technique::of_packet(kind);
            assert!(
                Technique::ALL.contains(&t),
                "{} maps to {} which is not in the registry",
                kind.name(),
                t.id()
            );
        }
    }

    #[test]
    fn the_default_policy_is_todays_behaviour() {
        let e = Policy::default().resolve();
        assert_eq!(e.preset, PolicyPreset::Standard);
        assert_eq!(e.ceiling, Hazard::Elicit);
        assert!(!e.forces_safe_mode());
        // Every technique a scan can compose is allowed by the default policy. The two
        // standalone techniques (Wake-on-LAN, DCP Ident) are only ever sent by an explicit
        // command, and an explicit command is its own consent.
        for t in Technique::ALL {
            if t.standalone() {
                assert!(
                    e.allows_explicit(t).is_ok(),
                    "{} is refused explicitly",
                    t.id()
                );
                continue;
            }
            if t.hazard().rank() > e.ceiling.rank() {
                // A technique above the ceiling is off by default — `web-write` is the first one
                // that is not standalone (D5: mutation needs `lab` or `yolo`).
                assert!(e.allows(t).is_err(), "{} is above the ceiling", t.id());
                continue;
            }
            assert!(e.allows(t).is_ok(), "{} is off by default", t.id());
        }
        assert_eq!(e.allows(Technique::Wol), Err(Denial::HazardCeiling));
        assert!(e.allows_explicit(Technique::Wol).is_ok());
        // An HTTP write is refused by the default policy and allowed under `lab`.
        assert!(e.allows(Technique::WebWrite).is_err());
        let lab = Policy {
            preset: PolicyPreset::Lab,
            ..Default::default()
        }
        .resolve();
        assert!(lab.allows(Technique::WebWrite).is_ok());
    }

    #[test]
    fn strict_allows_observe_and_ot_reads_and_nothing_above() {
        let e = Policy {
            preset: PolicyPreset::Strict,
            ..Default::default()
        }
        .resolve();
        assert_eq!(e.ceiling, Hazard::Observe);
        assert!(e.forces_safe_mode());
        assert!(e.allows(Technique::OtIdentify).is_ok());
        assert!(e.allows(Technique::DcpIdentify).is_ok());
        assert!(e.allows(Technique::TcpConnect).is_ok());
        // Wake-on-LAN is a durable state change.
        assert_eq!(e.allows(Technique::Wol), Err(Denial::HazardCeiling));
        let why = e
            .allows(Technique::Wol)
            .unwrap_err()
            .explain(Technique::Wol, e.ceiling);
        assert!(
            why.contains("--max-hazard mutate"),
            "unhelpful denial: {why}"
        );
    }

    #[test]
    fn only_and_skip_narrow_and_skip_wins() {
        let e = Policy {
            only: vec![Technique::TcpConnect, Technique::Http, Technique::Wol],
            skip: vec![Technique::Http],
            ..Default::default()
        }
        .resolve();
        assert!(e.allows(Technique::TcpConnect).is_ok());
        assert_eq!(e.allows(Technique::Http), Err(Denial::Skipped));
        assert_eq!(e.allows(Technique::Tls), Err(Denial::NotSelected));
        // The ceiling still applies to what --only selected.
        assert_eq!(e.allows(Technique::Wol), Err(Denial::HazardCeiling));
        assert_eq!(e.enabled(), vec![Technique::TcpConnect]);
    }

    #[test]
    fn max_hazard_overrides_the_preset_and_wol_unlocks() {
        let e = Policy {
            preset: PolicyPreset::Strict,
            max_hazard: Some(Hazard::Mutate),
            ..Default::default()
        }
        .resolve();
        assert_eq!(e.ceiling, Hazard::Mutate);
        assert!(!e.forces_safe_mode());
        assert!(e.allows(Technique::Wol).is_ok());
    }

    #[test]
    fn presets_carry_their_defaults_and_flags_override_them() {
        assert!(!PolicyPreset::Strict.credentials());
        assert!(PolicyPreset::Standard.credentials());
        assert!(!PolicyPreset::Standard.oob());
        assert!(PolicyPreset::Lab.oob());
        assert_eq!(PolicyPreset::Yolo.cleanup(), Cleanup::Never);

        let e = Policy {
            preset: PolicyPreset::Strict,
            credentials: Some(true),
            oob: Some(true),
            cleanup: Some(Cleanup::OnFailure),
            ..Default::default()
        }
        .resolve();
        assert!(e.credentials);
        assert!(e.oob);
        assert_eq!(e.cleanup, Cleanup::OnFailure);
    }

    #[test]
    fn ot_reads_rank_with_observe_but_stay_their_own_class() {
        assert_eq!(Hazard::OtRead.rank(), Hazard::Observe.rank());
        assert_ne!(Hazard::OtRead.id(), Hazard::Observe.id());
        assert_eq!(Technique::OtIdentify.hazard(), Hazard::OtRead);
        assert_eq!(Technique::DcpIdentify.hazard(), Hazard::OtRead);
        // No technique above observe can be OT.
        for t in Technique::ALL {
            if t.hazard() == Hazard::OtRead {
                assert_eq!(t.category(), Category::Industrial);
            }
        }
    }

    #[test]
    fn every_technique_has_exactly_one_category() {
        for c in Category::ALL {
            let n = Technique::ALL
                .into_iter()
                .filter(|t| t.category() == c)
                .count();
            assert!(n > 0, "category {} is empty", c.id());
        }
    }

    #[test]
    fn explain_names_the_flag_for_every_denial() {
        let e = Policy {
            preset: PolicyPreset::Strict,
            skip: vec![Technique::TcpConnect],
            only: vec![Technique::TcpConnect, Technique::Wol],
            ..Default::default()
        }
        .resolve();
        for (t, verdict) in e.explain() {
            if let Err(why) = verdict {
                assert!(
                    why.contains("--"),
                    "denial for {} names no flag: {why}",
                    t.id()
                );
            }
        }
    }

    #[test]
    fn apply_to_really_disables_the_refused_groups() {
        use crate::scan::Settings;
        let mut s = Settings {
            syn: true,
            syn_adaptive: true,
            arp_sweep: true,
            trace: true,
            jarm: true,
            favicon: true,
            udp: true,
            ot: true,
            ipv6_discover: true,
            dns: true,
            os_detect: true,
            services: true,
            scripts: "x.rhai".into(),
            ..Default::default()
        };
        Policy {
            skip: vec![
                Technique::TcpSyn,
                Technique::ArpSweep,
                Technique::Traceroute,
                Technique::Jarm,
                Technique::Favicon,
                Technique::UdpProbe,
                Technique::OtIdentify,
                Technique::Ipv6Discovery,
                Technique::Dns,
                Technique::OsIdent,
                Technique::Script,
            ],
            ..Default::default()
        }
        .resolve()
        .apply_to(&mut s);
        assert!(!s.syn && !s.syn_adaptive, "the SYN engine must stop");
        assert!(!s.arp_sweep && !s.trace && !s.jarm && !s.favicon);
        assert!(!s.udp && !s.ot && !s.ipv6_discover && !s.dns && !s.os_detect);
        assert!(
            s.scripts.is_empty(),
            "a skipped script technique must not run"
        );
        assert!(
            s.services,
            "identification stays on while one of its protocols is still allowed"
        );

        // Skipping every identification technique turns the detector off.
        let mut s = Settings {
            services: true,
            ..Default::default()
        };
        Policy {
            skip: vec![
                Technique::ServiceProbe,
                Technique::Http,
                Technique::Tls,
                Technique::Ssh,
                Technique::Smb,
                Technique::Rdp,
                Technique::Ldap,
            ],
            ..Default::default()
        }
        .resolve()
        .apply_to(&mut s);
        assert!(!s.services);
    }

    #[test]
    fn policy_serialises_into_a_scan_settings_snapshot() {
        let p = Policy {
            preset: PolicyPreset::Lab,
            max_hazard: Some(Hazard::Elicit),
            only: vec![Technique::TcpConnect, Technique::Http],
            skip: vec![Technique::Jarm],
            credentials: Some(true),
            oob: Some(false),
            cleanup: Some(Cleanup::Never),
        };
        let json = serde_json::to_string(&p).unwrap();
        let back: Policy = serde_json::from_str(&json).unwrap();
        assert_eq!(p, back);
        // A missing policy object reads as the default, so older snapshots still load.
        let legacy: Policy = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy, Policy::default());
    }
}
