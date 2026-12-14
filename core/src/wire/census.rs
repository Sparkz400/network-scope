// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The sender census (PLAN.md W2): every place in the engine that can put bytes on a socket,
//! listed by file, so the migration to one chokepoint is a checklist instead of a hope.
//!
//! This is the same technique the repository already uses for its invariants
//! (`this_module_cannot_transmit` reads `passive.rs`; `every_literal_detail_a_sender_records_is_in_the_plan`
//! reads the senders). It reads the source tree at test time with `std::fs` rather than
//! `include_str!`, so a file added tomorrow is counted tomorrow instead of silently missing.
//!
//! # The allow-list is enforced
//!
//! [`ROUTING`] classifies every file the census finds: the chokepoint itself, a sender that takes a
//! permit, a census pattern that is not a send (with the reason), or a **gap** — a real sender that
//! does not go through the kernel yet. The tests enforce it four ways:
//!
//! - [`every_sending_file_is_classified`]: a file that starts sending and is not in `ROUTING`
//!   fails, and so does an entry for a file that stopped sending. The list cannot rot in either
//!   direction.
//! - [`a_migrated_sender_proves_it_takes_a_permit`]: a `Migrated` entry must contain a permit type,
//!   a raw-capture class, or a chokepoint call in its production code — the kernel is not taken on
//!   trust.
//! - [`the_gap_list_may_only_shrink`]: the known gaps are named, and a new one is refused. Fixing
//!   one means deleting its line.
//! - [`a_not_a_send_or_gap_entry_explains_itself`]: every exemption and gap carries a real reason.
//!
//! [`print_sender_inventory`] stays `#[ignore]`d as the diagnostic: run
//! `cargo test -p network-scope-core --lib census -- --ignored --nocapture` to print the current
//! list with its routing.
use std::path::{Path, PathBuf};

/// A call that can put bytes on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Write {
    /// `write_all`, `write`, `try_write` on a socket or TLS stream.
    SocketWrite,
    /// `send_to`, `send` on a UDP socket.
    UdpSend,
    /// `send` on a raw capture handle.
    RawSend,
    /// Opening a connection (the write follows, but the census wants the site too).
    Connect,
    /// `send` on a *connected* UDP socket. `send_to` names its destination and was the only UDP
    /// pattern for a while; a connected socket sends with `send`, which is just as much a datagram
    /// leaving the machine.
    ConnectedSend,
}

impl Write {
    pub const ALL: [Self; 5] = [
        Self::SocketWrite,
        Self::UdpSend,
        Self::RawSend,
        Self::Connect,
        Self::ConnectedSend,
    ];
    pub const fn label(self) -> &'static str {
        match self {
            Self::SocketWrite => "socket-write",
            Self::UdpSend => "udp-send",
            Self::RawSend => "raw-send",
            Self::Connect => "connect",
            Self::ConnectedSend => "connected-send",
        }
    }
    const fn patterns(self) -> &'static [&'static str] {
        match self {
            Self::SocketWrite => &[".write_all(", ".try_write(", ".write("],
            Self::UdpSend => &[".send_to("],
            Self::RawSend => &["sendpacket", "send_packet"],
            Self::Connect => &["TcpStream::connect(", ".connect("],
            Self::ConnectedSend => &[".send("],
        }
    }
}

/// One source file and the counts of each write kind it contains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileSites {
    pub path: String,
    pub counts: [u32; 5],
}

impl FileSites {
    pub fn total(&self) -> u32 {
        self.counts.iter().sum()
    }
    /// The kinds this file contains, as labels.
    pub fn kinds(&self) -> Vec<&'static str> {
        Write::ALL
            .into_iter()
            .zip(self.counts)
            .filter(|(_, n)| *n > 0)
            .map(|(w, _)| w.label())
            .collect()
    }
}

/// Files whose sends already require a [`crate::authority::Permit`] (PLAN.md W2), the sender that
/// needs it, and the string that proves the gate is still there. The census asserts all three:
/// removing the permit from one of them fails a test instead of quietly re-opening the hole the
/// kernel exists to close.
pub const MIGRATED: &[(&str, &str, &str)] = &[
    // A UDP datagram: authorised as a mutation (waking a machine is a state change).
    ("wol.rs", "fn send", "authority::Permit<"),
    // A Modbus content read and a DCP identity frame: read-only industrial classes.
    ("ot.rs", "fn modbus_read", "authority::Permit<"),
    ("ot/readonly.rs", "fn send", "authority::Permit<"),
    // The raw capture sink and the two engines that drive it.
    ("capture.rs", "pub fn send", "authority::RawClass"),
    ("syn.rs", "fn io_loop", "authority::Permit<"),
    ("arp.rs", "fn io_loop", "authority::Permit<"),
    // The TLS handshake writes go through `wire::write_all`.
    ("tls.rs", "async fn hello", "wire::write_all"),
    // Service identification: SMB negotiate and session setup, probe payloads, the SSH banner
    // and HTTP requests.
    (
        "service/mod.rs",
        "async fn negotiate_once",
        "wire::write_all",
    ),
    ("service/http.rs", "async fn http_get", "wire::write_all"),
    ("service/ssh.rs", "async fn ssh_fields", "wire::write_all"),
    (
        "service/smb/mod.rs",
        "async fn smb2_exchange",
        "wire::write_all",
    ),
    // Fingerprints and the UDP path.
    ("jarm.rs", "async fn send", "wire::write_all"),
    ("favicon.rs", "async fn exchange", "wire::write_all"),
    ("udp.rs", "async fn probe_with", "wire::udp_send_async"),
];

/// How one sending file relates to the authority kernel (PLAN.md W2).
///
/// This table is the enforced allow-list: the census must find exactly these files, and every entry
/// must say what it is. A file that starts sending is not classified and fails
/// [`every_sending_file_is_classified`]; a file that stops sending fails until it is removed, so the
/// list cannot rot in either direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Routing {
    /// The chokepoint itself: `wire/` is where the permitted write happens.
    Chokepoint,
    /// Takes a permit (or a raw-capture class) and writes through the chokepoint's helpers.
    Migrated,
    /// Not a send at all: the census pattern matched a file write, a reader, a listener's reply or
    /// a test fixture. The reason is required.
    NotASend(&'static str),
    /// A real send that does **not** go through the kernel yet. The list is a ratchet: it may only
    /// shrink, and a new entry fails a test.
    Gap(&'static str),
}

/// Every file the census finds, and why it is allowed to look like a sender.
pub const ROUTING: &[(&str, Routing)] = &[
    ("wire/mod.rs", Routing::Chokepoint),
    // Migrated: each of these takes a permit and writes with `wire::write_all`/`wire::udp_send*`,
    // or owns a raw-capture handle that requires a `RawClass`.
    ("auth/ldap.rs", Routing::Migrated),
    ("auth/smb.rs", Routing::Migrated),
    ("capture.rs", Routing::Migrated),
    ("core.rs", Routing::Migrated),
    ("favicon.rs", Routing::Migrated),
    ("jarm.rs", Routing::Migrated),
    ("kerberos/asreq.rs", Routing::Migrated),
    ("ot.rs", Routing::Migrated),
    ("ot/extra.rs", Routing::Migrated),
    ("ot/opcua.rs", Routing::Migrated),
    ("ot/readonly.rs", Routing::Migrated),
    ("service/mod.rs", Routing::Migrated),
    ("service/smb/mod.rs", Routing::Migrated),
    ("service/ssh.rs", Routing::Migrated),
    ("tls.rs", Routing::Migrated),
    ("transport/mod.rs", Routing::Migrated),
    ("udp.rs", Routing::Migrated),
    ("web/client.rs", Routing::Migrated),
    ("web/h2/mod.rs", Routing::Migrated),
    ("web/discover.rs", Routing::Migrated),
    ("web/mutate.rs", Routing::Migrated),
    ("web/spider.rs", Routing::Migrated),
    ("notify.rs", Routing::Migrated),
    // Its sends go through `wire`; the `connect` sites take the `Allowed` token the wrapper holds.
    ("platform.rs", Routing::Migrated),
    ("snmp/mod.rs", Routing::Migrated),
    ("wol.rs", Routing::Migrated),
    // Not a send, or a send the kernel cannot reach at this layer yet.
    (
        "passive.rs",
        Routing::NotASend("must not transmit: its own test enforces that"),
    ),
    (
        "otpassive/mod.rs",
        Routing::NotASend("reads captured traffic; the raw-send match is a reader path"),
    ),
    (
        "plan.rs",
        Routing::NotASend("formats a packet plan; the matched calls write text"),
    ),
    (
        "service/probes.rs",
        Routing::NotASend("builds probe payloads; the send happens in service/mod.rs"),
    ),
    (
        "service/rdp.rs",
        Routing::NotASend("builds the RDP negotiation payload; the send is in service/mod.rs"),
    ),
    (
        "wirecap.rs",
        Routing::NotASend("writes a capture file; the socket use is the capture handle"),
    ),
    (
        "oob.rs",
        Routing::NotASend("replies to inbound hits the listener accepted"),
    ),
    (
        "snmp/testagent.rs",
        Routing::NotASend("a mock SNMP agent used by the tests"),
    ),
    // Real sends that do not take a permit yet. This list may only shrink.
];

/// The routing of one file, when the census found it.
pub fn routing_of(path: &str) -> Option<Routing> {
    ROUTING
        .iter()
        .find(|(p, _)| *p == path)
        .map(|(_, routing)| *routing)
}

/// The text with every `#[cfg(test)]` item removed, by brace matching.
///
/// A file may hold a `#[cfg(test)]` import block early and its sender far below it, so cutting at the
/// first marker would hide production code. This removes each test item and keeps the rest.
pub fn production_code(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("#[cfg(test)]") {
        out.push_str(&rest[..at]);
        let after = &rest[at..];
        // Skip to the opening brace of the item, then to its matching close.
        let Some(brace) = after.find('{') else {
            return out;
        };
        let mut depth = 0usize;
        let mut end = None;
        for (index, ch) in after[brace..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(brace + index + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        match end {
            Some(end) => rest = &after[end..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// Files whose sends can put bytes on the wire today.
pub fn migrated_files() -> Vec<&'static str> {
    MIGRATED.iter().map(|(f, _, _)| *f).collect()
}

/// Every `.rs` file under `root`, relative paths with `/` separators, sorted.
fn sources(root: &Path) -> Vec<(String, String)> {
    fn walk(dir: &Path, out: &mut Vec<(String, String)>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut items: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        items.sort();
        for path in items {
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                let rel = path
                    .strip_prefix(engine_src())
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, text));
            }
        }
    }
    let mut out = vec![];
    walk(root, &mut out);
    out.sort();
    out
}

/// The census over the engine's source tree.
pub fn census(root: &Path) -> Vec<FileSites> {
    let mut out = vec![];
    for (path, text) in sources(root) {
        // The census matches its own pattern strings; it is not a sender.
        if path == "wire/census.rs" {
            continue;
        }
        // Comments and the census itself are not send sites.
        let code = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut counts = [0u32; 5];
        // A `.write(` in a file that never mentions a socket type is a file or a formatter, not
        // a sender. Requiring the socket vocabulary in the same file is what keeps the census
        // about the wire instead of about every writer in the engine.
        let sockety = [
            "TcpStream",
            "UdpSocket",
            "TlsStream",
            "AsyncWrite",
            "OwnedWriteHalf",
            "Capture",
        ]
        .iter()
        .any(|t| code.contains(t));
        if !sockety {
            continue;
        }
        // A connected UDP socket sends with `.send(`, but so do channels and queues. Only count it
        // in a file that names a UDP socket and no channel type.
        let channels = ["mpsc", "Sender<", "oneshot", "broadcast::", "watch::"];
        let udp_send = code.contains("UdpSocket") && !channels.iter().any(|c| code.contains(c));
        for (i, w) in Write::ALL.into_iter().enumerate() {
            if matches!(w, Write::ConnectedSend) && !udp_send {
                continue;
            }
            for pattern in w.patterns() {
                counts[i] += code.matches(pattern).count() as u32;
            }
        }
        if counts.iter().any(|&n| n > 0) {
            out.push(FileSites { path, counts });
        }
    }
    out
}

/// The engine's source directory.
pub fn engine_src() -> &'static Path {
    Path::new(engine_src_str())
}

fn engine_src_str() -> &'static str {
    concat!(env!("CARGO_MANIFEST_DIR"), "/src")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> &'static Path {
        engine_src()
    }

    #[test]
    fn a_sender_census_runs() {
        let sites = census(root());
        assert!(!sites.is_empty(), "the census found no file at all");
        let names: Vec<&str> = sites.iter().map(|s| s.path.as_str()).collect();
        // The engine is known to send from these files today: `capture.rs` is where the raw pcap
        // handle transmits for the SYN engine and the ARP sweep, `udp.rs` has the UDP datagram
        // paths, and `core.rs`/`tls.rs` hold the async socket senders. If one disappears from the
        // census, either the code moved (update this list) or the census stopped working (fix it)
        // — both are worth failing on.
        for known in ["capture.rs", "udp.rs", "core.rs", "tls.rs"] {
            assert!(
                names.iter().any(|n| n.ends_with(known)),
                "the census stopped finding sends in {known}: {names:?}"
            );
        }
        assert!(
            sites.iter().any(|s| s.kinds().contains(&"udp-send")),
            "a UDP sender must appear: {names:?}"
        );
    }

    #[test]
    fn every_sending_file_is_classified() {
        let sites = census(root());
        let found: std::collections::BTreeSet<&str> =
            sites.iter().map(|s| s.path.as_str()).collect();
        let classified: std::collections::BTreeSet<&str> =
            ROUTING.iter().map(|(path, _)| *path).collect();
        // No duplicates: a second entry for a file would make the table ambiguous.
        assert_eq!(
            classified.len(),
            ROUTING.len(),
            "a file is classified twice"
        );
        let unclassified: Vec<&&str> = found.difference(&classified).collect();
        assert!(
            unclassified.is_empty(),
            "these files can send but are not classified in ROUTING — take a permit and mark them \
             Migrated, or say why they are not a send: {unclassified:?}"
        );
        let stale: Vec<&&str> = classified.difference(&found).collect();
        assert!(
            stale.is_empty(),
            "ROUTING lists files the census no longer finds sending — remove or fix them: {stale:?}"
        );
    }

    #[test]
    fn a_migrated_sender_proves_it_takes_a_permit() {
        for (file, routing) in ROUTING {
            if *routing != Routing::Migrated {
                continue;
            }
            let text = std::fs::read_to_string(engine_src().join(file))
                .unwrap_or_else(|e| panic!("{file}: {e}"));
            let prod = production_code(&text);
            // A chokepoint call cannot be written without a permit (its signature demands one), so
            // either the permit type, a raw-capture class, or such a call is proof enough.
            assert!(
                prod.contains("Permit<")
                    || prod.contains("RawClass")
                    || prod.contains("authorize::<")
                    || prod.contains("wire::write_all")
                    || prod.contains("wire::udp_send")
                    || prod.contains("authority::Allowed"),
                "{file} is marked Migrated but its production code takes no permit"
            );
        }
    }

    #[test]
    fn a_not_a_send_or_gap_entry_explains_itself() {
        for (file, routing) in ROUTING {
            match routing {
                Routing::NotASend(reason) | Routing::Gap(reason) => {
                    assert!(!reason.is_empty(), "{file}: an empty reason");
                    assert!(
                        reason.len() <= 100,
                        "{file}: the reason is a sentence, not a paragraph"
                    );
                    assert!(
                        !reason.to_lowercase().contains("todo")
                            && !reason.to_lowercase().contains("unknown"),
                        "{file}: the reason must say something"
                    );
                }
                Routing::Chokepoint | Routing::Migrated => {}
            }
        }
    }

    #[test]
    fn the_gap_list_may_only_shrink() {
        let gaps: Vec<&str> = ROUTING
            .iter()
            .filter(|(_, r)| matches!(r, Routing::Gap(_)))
            .map(|(f, _)| *f)
            .collect();
        // The known W2 remainder. Fixing one of these requires deleting its line above and this
        // entry; adding one is refused, because a new sender must not arrive as a gap.
        let known = [
            "notify.rs",
            "platform.rs",
            "snmp/mod.rs",
            "ot/extra.rs",
            "ot/opcua.rs",
        ];
        for gap in &gaps {
            assert!(
                known.contains(gap),
                "{gap} is a new gap; migrate it instead"
            );
        }
        assert!(gaps.len() <= known.len(), "the gap list grew: {gaps:?}");
        // The chokepoint must stay the chokepoint.
        assert_eq!(routing_of("wire/mod.rs"), Some(Routing::Chokepoint));
    }

    #[test]
    fn every_migrated_sender_still_requires_a_permit() {
        for (file, marker, gate) in MIGRATED {
            let path = engine_src().join(file);
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            assert!(
                text.contains(marker),
                "{file} lost its sender {marker:?}: update MIGRATED"
            );
            assert!(
                text.contains(gate),
                "{file} no longer takes a permit ({gate}): the W2 migration was undone"
            );
        }
        // The list is not empty and names real files, so it cannot decay into a no-op.
        assert!(!MIGRATED.is_empty());
        for file in migrated_files() {
            assert!(
                engine_src().join(file).is_file(),
                "{file} is not a source file"
            );
        }
    }

    #[test]
    #[ignore = "diagnostic: --ignored --nocapture prints the sender inventory"]
    fn print_sender_inventory() {
        let sites = census(root());
        println!(
            "{} files with {} write sites",
            sites.len(),
            sites.iter().map(FileSites::total).sum::<u32>()
        );
        for s in &sites {
            let routing = match routing_of(&s.path) {
                Some(Routing::Chokepoint) => "chokepoint",
                Some(Routing::Migrated) => "migrated",
                Some(Routing::NotASend(_)) => "not-a-send",
                Some(Routing::Gap(_)) => "GAP",
                None => "UNCLASSIFIED",
            };
            println!(
                "  {:<28} {:>3}  {:<12} {}",
                s.path,
                s.total(),
                routing,
                s.kinds().join(",")
            );
        }
        // The enforced allow-list lands when the permit kernel has migrated every sender; until
        // then this test is the checklist and the numbers above are the progress.
        let _ = Write::ALL;
    }
}
