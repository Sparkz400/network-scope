// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The send ledger (PLAN.md W2): a hash chain over what a scan sent, so the claim "these are
//! the packets this run emitted" is checkable rather than asserted.
//!
//! # What it commits to, exactly
//!
//! The sent log already counts packets by `(kind, detail)`, and that table is bounded (512 keys,
//! see [`crate::sendlog`]). The ledger commits to *that table at points in time*: every
//! [`FLUSH_EVERY`] packets it appends a [`Block`] holding the packet total and the SHA-256 of the
//! current table, chained to the previous block. [`Chain::seal`] appends the final block, so the
//! table a report or a JSON export shows is the table the chain ends on.
//!
//! It deliberately does **not** claim per-packet ordering or timing. A block says "by the time
//! the run had sent N packets, the table hashed to H"; it does not say which packet was 4,096th.
//! Per-event sequencing would need an unbounded event log (65 M packets on a /16), so that is the
//! trade this module makes and this paragraph is the record of it.
//!
//! # What verification proves, and what it does not
//!
//! [`Chain::verify`] recomputes every link from `seq = 0` and reports the first block whose hash
//! does not follow from its predecessor. A chain that verifies has not been edited without
//! rewriting every later block; it does **not** prove the run was not simulated wholesale, and it
//! does not cover traffic emitted outside the sent log (the kernel's own ARP/NDP, the stack's
//! retransmits and resets, the system resolver). [`crate::scope`] and the dry run are the record
//! of intent; this is the record of the log, and
//! its limit is stated wherever it is reported.
use crate::sendlog::PacketKind;
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

/// A chain block: the state of the sent log after `packets` packets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// 0-based position in the chain.
    pub seq: u64,
    /// Packets recorded when this block was appended.
    pub packets: u64,
    /// SHA-256 (hex) of the count table at that moment.
    pub table: String,
    /// Hash of the previous block (hex); all zeros for the first block.
    pub prev: String,
    /// Hash of this block (hex), over `prev || seq || packets || table`.
    pub sha: String,
}

/// How many packets between two blocks. Large enough to cost nothing on a big scan (one SHA-256
/// of a ≤512-entry table per 4,096 packets) and small enough that a truncated log is obvious.
pub const FLUSH_EVERY: u64 = 4096;

/// The hash of an empty table, used as the `table` of a zero-packet chain.
pub const EMPTY_TABLE_SHA: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The first block's predecessor: 32 zero bytes in hex.
pub fn origin() -> String {
    "0".repeat(64)
}

/// Hex SHA-256 of a count table, in the order `(kind, detail, count)`.
///
/// The encoding is unambiguous: each field is length-prefixed, so no detail string can imitate a
/// separator and make two different tables collide by construction.
pub fn table_digest(entries: &[(PacketKind, &str, u64)]) -> String {
    let mut buf = Vec::with_capacity(entries.len() * 32);
    buf.extend_from_slice(b"network-scope/sendlog/v1");
    for (kind, detail, count) in entries {
        let name = kind.name().as_bytes();
        buf.extend_from_slice(&(name.len() as u64).to_le_bytes());
        buf.extend_from_slice(name);
        buf.extend_from_slice(&(detail.len() as u64).to_le_bytes());
        buf.extend_from_slice(detail.as_bytes());
        buf.extend_from_slice(&count.to_le_bytes());
    }
    hex(digest(&SHA256, &buf).as_ref())
}

fn block_hash(prev: &str, seq: u64, packets: u64, table: &str) -> String {
    let mut buf = Vec::with_capacity(prev.len() + table.len() + 32);
    buf.extend_from_slice(b"network-scope/ledger/v1");
    buf.extend_from_slice(prev.as_bytes());
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(&packets.to_le_bytes());
    buf.extend_from_slice(table.as_bytes());
    hex(digest(&SHA256, &buf).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Why a chain does not verify.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tamper {
    /// The block's `sha` does not follow from its predecessor and contents.
    BrokenLink { seq: u64 },
    /// `seq` is not the position in the chain.
    OutOfOrder { at: usize, seq: u64 },
    /// `prev` does not name the previous block's hash.
    WrongPredecessor { seq: u64 },
    /// A block claims fewer packets than the one before it.
    PacketsWentBackwards { seq: u64 },
    /// The final block does not describe the table it is compared against.
    FinalTableMismatch,
    /// The cached head (`last`/`at_last`) does not follow from the last block.
    HeadMismatch,
    /// The chain lacks the final block [`Chain::seal`] appends.
    NotSealed,
}

impl std::fmt::Display for Tamper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BrokenLink { seq } => write!(f, "block {seq} does not hash from its predecessor"),
            Self::OutOfOrder { at, seq } => {
                write!(f, "block at position {at} says seq {seq}")
            }
            Self::WrongPredecessor { seq } => write!(f, "block {seq} names the wrong predecessor"),
            Self::PacketsWentBackwards { seq } => {
                write!(
                    f,
                    "block {seq} claims fewer packets than the block before it"
                )
            }
            Self::FinalTableMismatch => {
                write!(f, "the sealed block does not describe the final sent log")
            }
            Self::HeadMismatch => write!(f, "the chain head does not follow from its last block"),
            Self::NotSealed => write!(f, "the chain was never sealed"),
        }
    }
}

impl std::error::Error for Tamper {}

/// The chain so far. Appended to by [`crate::sendlog::SentLog`] under the same lock that counts
/// packets, so it costs one extra map insert per packet and one hash per [`FLUSH_EVERY`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Chain {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    blocks: Vec<Block>,
    /// Hash of the last block (or [`origin`]).
    last: String,
    /// Packet total at the last block.
    at_last: u64,
    /// [`Chain::seal`] has run.
    sealed: bool,
}

impl Default for Chain {
    fn default() -> Self {
        Self::new()
    }
}

impl Chain {
    pub fn new() -> Self {
        Self {
            blocks: vec![],
            last: origin(),
            at_last: 0,
            sealed: false,
        }
    }
    /// Appends a block when at least [`FLUSH_EVERY`] packets arrived since the previous one.
    /// Called with the current table and total, from the sent log's own lock.
    pub fn maybe_flush(&mut self, packets: u64, entries: &[(PacketKind, &str, u64)]) {
        if self.sealed || packets.saturating_sub(self.at_last) < FLUSH_EVERY {
            return;
        }
        self.push(packets, entries);
    }
    /// Appends the final block. Idempotent: sealing twice keeps the first seal.
    pub fn seal(&mut self, packets: u64, entries: &[(PacketKind, &str, u64)]) {
        if self.sealed {
            return;
        }
        self.push(packets, entries);
        self.sealed = true;
    }
    fn push(&mut self, packets: u64, entries: &[(PacketKind, &str, u64)]) {
        let seq = self.blocks.len() as u64;
        let table = table_digest(entries);
        let sha = block_hash(&self.last, seq, packets, &table);
        self.blocks.push(Block {
            seq,
            packets,
            table,
            prev: self.last.clone(),
            sha: sha.clone(),
        });
        self.last = sha;
        self.at_last = packets;
    }
    /// The blocks, oldest first.
    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }
    pub fn is_sealed(&self) -> bool {
        self.sealed
    }
    /// The chain head: the hash a report can quote.
    pub fn root(&self) -> &str {
        &self.last
    }
    /// Recomputes every link, then checks the final block against `entries` when the chain is
    /// sealed. Returns the number of blocks checked.
    pub fn verify(&self, entries: &[(PacketKind, &str, u64)]) -> Result<usize, Tamper> {
        let mut prev = origin();
        let mut last_packets = 0;
        for (i, b) in self.blocks.iter().enumerate() {
            if b.seq != i as u64 {
                return Err(Tamper::OutOfOrder { at: i, seq: b.seq });
            }
            if b.prev != prev {
                return Err(Tamper::WrongPredecessor { seq: b.seq });
            }
            if b.packets < last_packets {
                return Err(Tamper::PacketsWentBackwards { seq: b.seq });
            }
            if block_hash(&b.prev, b.seq, b.packets, &b.table) != b.sha {
                return Err(Tamper::BrokenLink { seq: b.seq });
            }
            prev = b.sha.clone();
            last_packets = b.packets;
        }
        // The cached head is part of the chain's state, not a comment on it: a deserialized chain
        // whose `last`/`at_last` no longer follow from its blocks is edited, not merely unsealed.
        match self.blocks.last() {
            Some(last) => {
                if self.last != last.sha || self.at_last != last.packets {
                    return Err(Tamper::HeadMismatch);
                }
            }
            None => {
                if self.last != origin() || self.at_last != 0 {
                    return Err(Tamper::HeadMismatch);
                }
            }
        }
        // A chain that was never sealed cannot be checked against the log it claims to describe.
        // Accepting it would let an edited file pass by clearing the `sealed` flag, so this is a
        // failure and the message says why.
        if !self.sealed {
            return Err(Tamper::NotSealed);
        }
        let Some(final_block) = self.blocks.last() else {
            return Err(Tamper::NotSealed);
        };
        if table_digest(entries) != final_block.table {
            return Err(Tamper::FinalTableMismatch);
        }
        Ok(self.blocks.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(n: u64) -> Vec<(PacketKind, &'static str, u64)> {
        vec![(PacketKind::TcpConnect, "port scan", n)]
    }

    #[test]
    fn a_short_chain_seals_with_one_block_and_verifies() {
        let mut c = Chain::new();
        // Below the flush threshold: nothing until sealed.
        c.maybe_flush(100, &entries(100));
        assert!(c.is_empty());
        c.seal(100, &entries(100));
        assert_eq!(c.blocks().len(), 1);
        assert!(c.is_sealed());
        assert_eq!(c.verify(&entries(100)), Ok(1));
        assert_eq!(c.blocks()[0].prev, origin());
        assert_eq!(c.blocks()[0].packets, 100);
        assert_eq!(c.root(), c.blocks()[0].sha);
    }

    #[test]
    fn blocks_flush_every_threshold_and_chain_together() {
        let mut c = Chain::new();
        for n in [FLUSH_EVERY, FLUSH_EVERY * 2, FLUSH_EVERY * 3] {
            c.maybe_flush(n, &entries(n));
        }
        assert_eq!(c.blocks().len(), 3);
        c.seal(FLUSH_EVERY * 3 + 10, &entries(FLUSH_EVERY * 3 + 10));
        assert_eq!(c.blocks().len(), 4);
        assert_eq!(c.verify(&entries(FLUSH_EVERY * 3 + 10)), Ok(4));
        // Every block names its predecessor.
        for pair in c.blocks().windows(2) {
            assert_eq!(pair[1].prev, pair[0].sha);
        }
    }

    #[test]
    fn an_edited_block_is_reported_with_its_position() {
        let mut c = Chain::new();
        c.seal(10, &entries(10));
        let mut blocks = c.blocks().to_vec();
        blocks[0].table = table_digest(&entries(11));
        let forged = Chain {
            blocks,
            last: c.root().to_string(),
            at_last: 10,
            sealed: true,
        };
        assert_eq!(
            forged.verify(&entries(10)),
            Err(Tamper::BrokenLink { seq: 0 })
        );
    }

    #[test]
    fn an_edited_table_fails_at_the_seal() {
        let mut c = Chain::new();
        c.seal(10, &entries(10));
        // The chain is intact, but the log it claims to describe is not.
        assert_eq!(c.verify(&entries(11)), Err(Tamper::FinalTableMismatch));
    }

    #[test]
    fn a_dropped_or_reordered_block_fails() {
        let mut c = Chain::new();
        for n in 1..=3 {
            c.maybe_flush(n * FLUSH_EVERY, &entries(n));
        }
        c.seal(3 * FLUSH_EVERY, &entries(3));
        let mut blocks = c.blocks().to_vec();
        blocks.remove(1);
        let dropped = Chain {
            blocks,
            last: c.root().to_string(),
            at_last: 3 * FLUSH_EVERY,
            sealed: true,
        };
        assert!(dropped.verify(&entries(3)).is_err());

        let mut blocks = c.blocks().to_vec();
        blocks.swap(0, 1);
        let swapped = Chain {
            blocks,
            last: c.root().to_string(),
            at_last: 3 * FLUSH_EVERY,
            sealed: true,
        };
        assert!(swapped.verify(&entries(3)).is_err());
    }

    #[test]
    fn the_table_digest_cannot_be_confused_by_separators() {
        // A detail containing the separator of another encoding must not collide with the split
        // form; the length prefix is what makes that true.
        let a = table_digest(&[(PacketKind::TcpConnect, "a,b", 1)]);
        let b = table_digest(&[(PacketKind::TcpConnect, "a", 1)]);
        assert_ne!(a, b);
        let c = table_digest(&[(PacketKind::TcpConnect, "", 0)]);
        assert_ne!(a, c);
        // Order matters: the table is emitted in sorted order by the caller.
        let x = table_digest(&[
            (PacketKind::TcpConnect, "a", 1),
            (PacketKind::IcmpEcho, "b", 1),
        ]);
        let y = table_digest(&[
            (PacketKind::IcmpEcho, "b", 1),
            (PacketKind::TcpConnect, "a", 1),
        ]);
        assert_ne!(x, y);
    }

    #[test]
    fn sealing_twice_is_idempotent() {
        let mut c = Chain::new();
        c.seal(10, &entries(10));
        let root = c.root().to_string();
        c.seal(10, &entries(10));
        assert_eq!(c.root(), root);
        assert_eq!(c.blocks().len(), 1);
    }

    #[test]
    fn a_chain_round_trips_through_json() {
        let mut c = Chain::new();
        c.seal(5, &entries(5));
        let json = serde_json::to_string(&c).unwrap();
        let back: Chain = serde_json::from_str(&json).unwrap();
        assert_eq!(back, c);
        assert_eq!(back.verify(&entries(5)), Ok(1));
        // An empty object is a fresh chain, so older snapshots still load.
        let legacy: Chain = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy, Chain::new());
    }

    #[test]
    fn an_unsealed_chain_does_not_verify_against_a_log() {
        // Clearing the `sealed` flag used to let an edited log pass; it is now a failure.
        let mut c = Chain::new();
        c.seal(5, &entries(5));
        let mut value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        value["sealed"] = serde_json::Value::Bool(false);
        let edited: Chain = serde_json::from_value(value).unwrap();
        assert_eq!(edited.verify(&entries(5)), Err(Tamper::NotSealed));
    }

    #[test]
    fn a_forged_head_does_not_verify() {
        let mut c = Chain::new();
        c.seal(5, &entries(5));
        let mut value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        value["last"] = serde_json::Value::String(origin());
        let edited: Chain = serde_json::from_value(value).unwrap();
        assert_eq!(edited.verify(&entries(5)), Err(Tamper::HeadMismatch));
    }
}
