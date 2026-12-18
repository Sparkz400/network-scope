// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! OT program and configuration diff between two scans (PLAN.md W10).
//!
//! Read-only identification of a PLC exposes more than "a PLC is there": S7 returns its module and
//! component identification (order number, firmware, serial), CIP returns the identity object
//! (vendor, device type, product name, revision, serial), Modbus returns the device identification
//! objects, OPC UA returns the build info and endpoint list. Those strings are the closest thing an
//! OT device offers to a program fingerprint without writing to it — and they change when a device
//! is reprogrammed, replaced, or has its firmware updated.
//!
//! This module compares two stored scans and reports those changes, with each change classified and
//! each class carrying what it **does prove** and what it **does not**: an order number that changed
//! is not a logic change (a replacement CPU keeps its order number, a firmware update does not change
//! the ladder), and a device whose identification strings are identical may still have had its logic
//! changed — read-only identification cannot see that. Saying so is the point.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::store::Snapshot;

/// What kind of change a single identity field is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    /// Firmware, revision or build information: an update was applied (or a device replaced).
    Firmware,
    /// Module, component, order number or serial: the hardware changed, or its program packages did.
    Hardware,
    /// Vendor, product, model, name: the device describes itself differently.
    Identity,
    /// An OT protocol key with a value of its own (endpoints, errors, counters).
    Other,
}

impl Class {
    pub fn id(self) -> &'static str {
        match self {
            Self::Firmware => "firmware",
            Self::Hardware => "hardware",
            Self::Identity => "identity",
            Self::Other => "other",
        }
    }
    /// What a change of this class proves.
    pub fn proves(self) -> &'static str {
        match self {
            Self::Firmware => {
                "the firmware revision the device reports changed: an update was applied, a \
                 replacement was installed, or the device now reports a different build"
            }
            Self::Hardware => {
                "the hardware identity the device reports changed: a module, package or the CPU was \
                 replaced or re-ordered"
            }
            Self::Identity => {
                "the device's self-description changed: its product, vendor or name is reported \
                 differently than before"
            }
            Self::Other => "an OT identity field the protocol exposes changed",
        }
    }
    /// What a change of this class does not prove.
    pub fn does_not_prove(self) -> &'static str {
        match self {
            Self::Firmware => {
                "that the control logic changed: a firmware update usually keeps the program, and a \
                 logic change usually keeps the revision"
            }
            Self::Hardware => {
                "that the program changed: a replaced module may hold the old program, and a \
                 reprogrammed device keeps its order number"
            }
            Self::Identity => "anything about the program or its state",
            Self::Other => {
                "that the change matters: the field may be a counter or an endpoint list"
            }
        }
    }
}

/// One changed field of one device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub ip: IpAddr,
    pub key: String,
    pub class: Class,
    /// The value in the older scan (`None`: the field is new).
    pub from: Option<String>,
    /// The value in the newer scan (`None`: the field is gone).
    pub to: Option<String>,
    pub proves: String,
    pub does_not_prove: String,
}

/// One device's difference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub ip: IpAddr,
    pub changes: Vec<Change>,
    /// OT identity fields present in both scans and equal.
    pub unchanged: usize,
    /// True when the device reported OT identity in both scans (a change of presence is its own
    /// signal, see `appeared`/`vanished`).
    pub present_before: bool,
    pub present_after: bool,
}

/// The report of one comparison.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub left_scan: i64,
    pub right_scan: i64,
    pub devices: Vec<Device>,
    /// Devices that reported no OT identity before and do now.
    pub appeared: Vec<IpAddr>,
    /// Devices that reported OT identity before and no longer do.
    pub vanished: Vec<IpAddr>,
    /// Fields compared per device, for the summary line.
    pub fields_compared: usize,
    pub changed: usize,
    pub notes: Vec<String>,
}

impl Report {
    /// True when no OT identity changed.
    pub fn is_quiet(&self) -> bool {
        self.changed == 0 && self.appeared.is_empty() && self.vanished.is_empty()
    }
    /// The changes of `class`, across devices.
    pub fn of(&self, class: Class) -> impl Iterator<Item = &Change> {
        self.devices
            .iter()
            .flat_map(|d| d.changes.iter())
            .filter(move |c| c.class == class)
    }
}

/// The OT identity of one host: every key that carries a protocol prefix (the OT protocols record
/// theirs as `<protocol>.<field>`, see `ot::identify`).
fn ot_identity(host: &crate::scan::Host) -> BTreeMap<String, String> {
    host.identity
        .iter()
        .filter(|(key, _)| is_ot_key(key))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// The identity-key prefixes the OT probes write: the protocol labels `ot::identify` (its
/// `TARGETS` table, `identify_tcp_more` and `ot.refused`) puts before the field name. A scan that
/// ran with `--ot` is the only producer.
///
/// Both forms of the two labels that changed are accepted: `ENIP` was renamed to the real
/// `EtherNet/IP` label and `FINS` to `Omron FINS`/`Omron FINS/TCP`, and a scan stored by an older
/// build still carries the old keys.
const PREFIXES: [&str; 17] = [
    "S7.",
    "Modbus",
    "ENIP",
    "EtherNet/IP",
    "BACnet",
    "OPC UA",
    "FINS",
    "Omron FINS",
    "MELSEC",
    "DNP3",
    "Fox",
    "Niagara Fox",
    "MQTT",
    "KNX",
    "KNXnet/IP",
    "ot.",
    "OT.",
];

/// True for the identity keys the OT probes write.
fn is_ot_key(key: &str) -> bool {
    PREFIXES.iter().any(|p| key.starts_with(p))
}

/// Classifies one identity field by its name, lowercased. The order matters: a key that says
/// "firmware" is firmware even when it also says "module".
pub fn classify(key: &str) -> Class {
    let key = key.to_lowercase();
    for (class, needles) in [
        (
            Class::Firmware,
            &[
                "revision", "firmware", "build", "version", "sw_", "hardware",
            ][..],
        ),
        (
            Class::Hardware,
            &[
                "module",
                "component",
                "order",
                "serial",
                "szl",
                "part",
                "article",
                "rack",
                "slot",
            ][..],
        ),
        (
            Class::Identity,
            &[
                "vendor",
                "product",
                "model",
                "device_type",
                "devicetype",
                "name",
            ][..],
        ),
    ] {
        if needles.iter().any(|n| key.contains(n)) {
            return class;
        }
    }
    Class::Other
}

/// Compares the OT identity of every device in two scans.
///
/// A host that appears in both with no OT identity is not a device this report talks about; a host
/// whose OT identity is new or gone is in `appeared`/`vanished`, because "the device stopped
/// answering OT" is as interesting as "its firmware changed".
pub fn diff(left: &Snapshot, right: &Snapshot, left_scan: i64, right_scan: i64) -> Report {
    let before: BTreeMap<IpAddr, BTreeMap<String, String>> = left
        .hosts
        .iter()
        .map(|h| (h.ip, ot_identity(h)))
        .filter(|(_, id)| !id.is_empty())
        .collect();
    let after: BTreeMap<IpAddr, BTreeMap<String, String>> = right
        .hosts
        .iter()
        .map(|h| (h.ip, ot_identity(h)))
        .filter(|(_, id)| !id.is_empty())
        .collect();
    let mut devices = vec![];
    let mut appeared = vec![];
    let mut vanished = vec![];
    let mut fields_compared = 0;
    let mut changed = 0;
    let mut ips: Vec<IpAddr> = before.keys().chain(after.keys()).copied().collect();
    ips.sort_unstable();
    ips.dedup();
    for ip in ips {
        let (b, a) = (before.get(&ip), after.get(&ip));
        match (b, a) {
            (Some(b), Some(a)) => {
                let mut changes = vec![];
                let mut unchanged = 0;
                let mut keys: Vec<&String> = b.keys().chain(a.keys()).collect();
                keys.sort_unstable();
                keys.dedup();
                for key in keys {
                    fields_compared += 1;
                    match (b.get(key), a.get(key)) {
                        (Some(x), Some(y)) if x == y => unchanged += 1,
                        (x, y) => {
                            let class = classify(key);
                            changes.push(Change {
                                ip,
                                key: key.clone(),
                                class,
                                from: x.cloned(),
                                to: y.cloned(),
                                proves: class.proves().to_string(),
                                does_not_prove: class.does_not_prove().to_string(),
                            });
                            changed += 1;
                        }
                    }
                }
                changes.sort_by(|x, y| x.class.cmp(&y.class).then_with(|| x.key.cmp(&y.key)));
                devices.push(Device {
                    ip,
                    changes,
                    unchanged,
                    present_before: true,
                    present_after: true,
                });
            }
            (None, Some(_)) => appeared.push(ip),
            (Some(_), None) => vanished.push(ip),
            (None, None) => {}
        }
    }
    // Devices with no change are kept when they were compared: "nothing changed" is a result.
    devices.retain(|d| d.present_before && d.present_after);
    let mut notes = vec![
        "This compares what the OT protocols expose read-only (identification, module and build \
         information). A control-logic change that leaves those strings identical is invisible here."
            .to_string(),
    ];
    if appeared.is_empty() && vanished.is_empty() && changed == 0 {
        notes.push("no OT identity changed between the two scans".to_string());
    }
    Report {
        left_scan,
        right_scan,
        devices,
        appeared,
        vanished,
        fields_compared,
        changed,
        notes,
    }
}

/// The text report: what changed, grouped by class, with the honest reading after it.
pub fn text(report: &Report) -> String {
    let mut out = format!(
        "OT program diff of scan #{} against #{}: {} device(s), {} field(s) compared, {} change(s).\n",
        report.right_scan,
        report.left_scan,
        report.devices.len(),
        report.fields_compared,
        report.changed
    );
    for class in [
        Class::Firmware,
        Class::Hardware,
        Class::Identity,
        Class::Other,
    ] {
        let changes: Vec<&Change> = report.of(class).collect();
        if changes.is_empty() {
            continue;
        }
        out.push_str(&format!("\n{} ({}):\n", class.id(), changes.len()));
        for c in changes {
            out.push_str(&format!(
                "  {} {}: {} -> {}\n",
                c.ip,
                c.key,
                c.from.as_deref().unwrap_or("(absent)"),
                c.to.as_deref().unwrap_or("(absent)")
            ));
        }
        out.push_str(&format!("  proves: {}\n", class.proves()));
        out.push_str(&format!("  does not prove: {}\n", class.does_not_prove()));
    }
    if !report.appeared.is_empty() {
        out.push_str("\nOT identity appeared on: ");
        out.push_str(
            &report
                .appeared
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        );
        out.push('\n');
    }
    if !report.vanished.is_empty() {
        out.push_str("OT identity vanished on: ");
        out.push_str(
            &report
                .vanished
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        );
        out.push('\n');
    }
    for note in &report.notes {
        out.push_str(&format!("Note: {note}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::Host;
    use std::collections::BTreeSet;

    fn device(ip: &str, identity: &[(&str, &str)]) -> Host {
        let mut h = Host {
            ip: ip.parse().unwrap(),
            responding: true,
            ping: None,
            ttl: None,
            hostname: String::new(),
            mac: String::new(),
            open: vec![],
            closed: 0,
            unanswered: 0,
            errors: vec![],
            ports_checked: true,
            identity: BTreeMap::new(),
            udp_open: vec![],
            trace: vec![],
        };
        for (k, v) in identity {
            h.identity.insert((*k).to_string(), (*v).to_string());
        }
        h
    }

    fn snapshot(hosts: Vec<Host>) -> Snapshot {
        Snapshot {
            targets: "10.0.0.0/24".into(),
            complete: true,
            settings: crate::scan::Settings::default(),
            hosts,
            observations: vec![],
            notes: Default::default(),
            sent: vec![],
        }
    }

    #[test]
    fn a_firmware_change_is_firmware_and_a_product_change_is_identity() {
        assert_eq!(classify("S7.module_ident.firmware"), Class::Firmware);
        assert_eq!(classify("ENIP.revision"), Class::Firmware);
        assert_eq!(classify("Modbus.product_name"), Class::Identity);
        assert_eq!(classify("S7.module_ident.order_number"), Class::Hardware);
        assert_eq!(classify("OPC UA.build_info"), Class::Firmware);
        assert_eq!(classify("BACnet.device_id"), Class::Other);
    }

    #[test]
    fn a_changed_firmware_revision_is_reported_with_its_reading() {
        let before = snapshot(vec![device(
            "10.0.0.5",
            &[
                ("ENIP.product_name", "CompactLogix"),
                ("ENIP.revision", "32.011"),
            ],
        )]);
        let after = snapshot(vec![device(
            "10.0.0.5",
            &[
                ("ENIP.product_name", "CompactLogix"),
                ("ENIP.revision", "33.001"),
            ],
        )]);
        let report = diff(&before, &after, 1, 2);
        assert_eq!(report.changed, 1, "{report:?}");
        let change = &report.devices[0].changes[0];
        assert_eq!(change.class, Class::Firmware);
        assert_eq!(change.from.as_deref(), Some("32.011"));
        assert_eq!(change.to.as_deref(), Some("33.001"));
        assert!(change.does_not_prove.contains("control logic"));
        assert_eq!(report.of(Class::Firmware).count(), 1);
        assert!(!report.is_quiet());
    }

    /// The keys `ot::identify` writes carry the protocol labels of its `TARGETS` table
    /// (`EtherNet/IP`, `Omron FINS`, `Niagara Fox`), so a change there is a change of an OT device.
    #[test]
    fn the_identity_keys_identification_writes_are_compared() {
        let before = snapshot(vec![device(
            "10.0.0.5",
            &[
                ("EtherNet/IP.product_name", "CompactLogix 5380"),
                ("Omron FINS.model", "CP1L"),
                ("Niagara Fox.product", "Niagara"),
            ],
        )]);
        let after = snapshot(vec![device(
            "10.0.0.5",
            &[
                ("EtherNet/IP.product_name", "CompactLogix 5480"),
                ("Omron FINS.model", "CP1H"),
                ("Niagara Fox.product", "Niagara"),
            ],
        )]);
        let report = diff(&before, &after, 1, 2);
        assert_eq!(report.changed, 2, "{report:?}");
        let keys: BTreeSet<&str> = report.devices[0]
            .changes
            .iter()
            .map(|c| c.key.as_str())
            .collect();
        assert!(keys.contains("EtherNet/IP.product_name"), "{keys:?}");
        assert!(keys.contains("Omron FINS.model"), "{keys:?}");
        assert!(
            report
                .of(Class::Identity)
                .any(|c| c.key == "EtherNet/IP.product_name"),
            "{report:?}"
        );
        // A scan stored by an older build carries the old abbreviations; they still count.
        for key in [
            "ENIP.product_name",
            "FINS.model",
            "Fox.hello",
            "Omron FINS/TCP.model",
            "KNXnet/IP.device",
            "ot.refused",
        ] {
            assert!(is_ot_key(key), "{key} is OT identity");
        }
        // And a key that is not OT identity is not compared.
        for key in ["svc.502", "http.80.title", "tls.443.subject", "banner.22"] {
            assert!(!is_ot_key(key), "{key} is not OT identity");
        }
    }

    #[test]
    fn identical_identity_is_quiet_and_still_says_what_it_cannot_see() {
        let before = snapshot(vec![device(
            "10.0.0.5",
            &[("S7.component_ident", "CPU 1516")],
        )]);
        let after = snapshot(vec![device(
            "10.0.0.5",
            &[("S7.component_ident", "CPU 1516")],
        )]);
        let report = diff(&before, &after, 1, 2);
        assert!(report.is_quiet(), "{report:?}");
        assert_eq!(report.devices[0].unchanged, 1);
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("control-logic change")),
            "{:?}",
            report.notes
        );
        let text = text(&report);
        assert!(text.contains("0 change(s)"), "{text}");
    }

    #[test]
    fn a_device_that_stops_answering_ot_is_not_silent() {
        let before = snapshot(vec![device(
            "10.0.0.5",
            &[("S7.component_ident", "CPU 1516")],
        )]);
        let after = snapshot(vec![device("10.0.0.5", &[])]);
        let report = diff(&before, &after, 1, 2);
        assert_eq!(report.vanished.len(), 1);
        assert!(!report.is_quiet());
        assert!(text(&report).contains("vanished"));
    }
}
