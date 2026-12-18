// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! HPACK header compression for HTTP/2 (RFC 7541): the static table, the per-connection dynamic
//! table, integer and string primitives, and a decoder that knows Huffman literals.
//!
//! The encoder is deliberately plain: literal header fields without indexing and without Huffman,
//! which every peer must accept (Section 6.1: indexing is optional). That keeps our own requests
//! readable and small enough for a scan while the decoder does the hard part — servers index
//! aggressively and Huffman-encode nearly everything.
//!
//! What the decoder enforces, because a hostile server is the expected case: a dynamic table size
//! update at the start of a block only, a table size at or below what we advertised, and no index
//! outside the tables.

use super::huffman;

/// The static table, index 1 first (RFC 7541 Appendix A).
pub(crate) const STATIC: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// Default dynamic table size we advertise, and the ceiling we accept (RFC 7541 Section 6.5.2).
pub(crate) const DEFAULT_TABLE_SIZE: usize = 4096;

/// One decoded header field.
pub(crate) type Field = (String, String);

/// The decoder half of a connection: the dynamic table and its size budget.
#[derive(Debug)]
pub(crate) struct Decoder {
    dynamic: std::collections::VecDeque<Field>,
    size: usize,
    max_size: usize,
    /// The largest size the peer was told it may use (SETTINGS_HEADER_TABLE_SIZE).
    allowed: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new(DEFAULT_TABLE_SIZE)
    }
}

impl Decoder {
    pub(crate) fn new(allowed: usize) -> Self {
        Self {
            dynamic: std::collections::VecDeque::new(),
            size: 0,
            max_size: allowed,
            allowed,
        }
    }

    /// Decodes one header block. `Err` covers every protocol violation this decoder can see, with
    /// the byte offset that named it, because a malformed block makes the connection unusable.
    pub(crate) fn decode(&mut self, block: &[u8]) -> Result<Vec<Field>, String> {
        let mut at = 0;
        let mut out = Vec::new();
        // A table size update is only valid before the first field, and RFC 7541 Section 4.2 lets
        // the encoder send two in a row (a shrink and the new size) — but not a third.
        let mut fields_seen = false;
        let mut size_updates = 0usize;
        while at < block.len() {
            let byte = block[at];
            if byte & 0x80 != 0 {
                // Indexed header field.
                let (index, next) = integer(block, at, 7)?;
                at = next;
                if index == 0 {
                    return Err("an indexed header field with index 0".into());
                }
                out.push(self.lookup(index)?);
                fields_seen = true;
            } else if byte & 0x40 != 0 {
                // Literal with incremental indexing.
                let (index, next) = integer(block, at, 6)?;
                at = next;
                let field = self.literal(block, &mut at, index)?;
                self.insert(field.clone());
                out.push(field);
                fields_seen = true;
            } else if byte & 0x20 != 0 {
                // Dynamic table size update: only before the first field, at most twice, and never
                // above what we allowed.
                if fields_seen {
                    return Err("a table size update after the first field".into());
                }
                size_updates += 1;
                if size_updates > 2 {
                    return Err("more than two table size updates before the first field".into());
                }
                let (size, next) = integer(block, at, 5)?;
                at = next;
                if size > self.allowed {
                    return Err(format!(
                        "a dynamic table size of {size} above the advertised {}",
                        self.allowed
                    ));
                }
                self.max_size = size;
                self.evict_to_fit(0);
            } else {
                // Literal without indexing (0x00) or never indexed (0x10).
                let (index, next) = integer(block, at, 4)?;
                at = next;
                out.push(self.literal(block, &mut at, index)?);
                fields_seen = true;
            }
        }
        Ok(out)
    }

    fn literal(&mut self, block: &[u8], at: &mut usize, index: usize) -> Result<Field, String> {
        let name = if index == 0 {
            string(block, at)?
        } else {
            self.lookup(index)?.0
        };
        let value = string(block, at)?;
        Ok((name, value))
    }

    fn lookup(&self, index: usize) -> Result<Field, String> {
        if let Some(field) = static_field(index) {
            return Ok(field);
        }
        if index <= STATIC.len() {
            return Err(format!("header index {index} outside the tables"));
        }
        let position = index - STATIC.len() - 1;
        self.dynamic
            .get(position)
            .cloned()
            .ok_or_else(|| format!("header index {index} outside the tables"))
    }

    fn insert(&mut self, field: Field) {
        let cost = field.0.len() + field.1.len() + 32;
        self.size += cost;
        self.dynamic.push_front(field);
        self.evict_to_fit(0);
    }

    fn evict_to_fit(&mut self, extra: usize) {
        while self.size + extra > self.max_size {
            let Some(last) = self.dynamic.pop_back() else {
                break;
            };
            self.size -= last.0.len() + last.1.len() + 32;
        }
    }
}

/// Resolves `index` against the static table (1-based), or `None` when it is dynamic.
fn static_field(index: usize) -> Option<Field> {
    index
        .checked_sub(1)
        .and_then(|i| STATIC.get(i))
        .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
}

/// An HPACK integer (RFC 7541 Section 5.1): `prefix` low bits of `block[at]`, continuation bytes
/// after it. Returns the value and the offset after it.
fn integer(block: &[u8], at: usize, prefix: u8) -> Result<(usize, usize), String> {
    let mask = (1u16 << prefix) - 1;
    let first = u16::from(*block.get(at).ok_or("a truncated HPACK integer")?);
    let mut value = usize::from(first & mask);
    let mut at = at + 1;
    if value < usize::from(mask) {
        return Ok((value, at));
    }
    let mut shift = 0u32;
    loop {
        let byte = *block.get(at).ok_or("a truncated HPACK integer")?;
        at += 1;
        let add = usize::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or("an HPACK integer that overflows")?;
        value = value
            .checked_add(add)
            .ok_or("an HPACK integer that overflows")?;
        if byte & 0x80 == 0 {
            return Ok((value, at));
        }
        shift += 7;
        if shift > 28 {
            return Err("an HPACK integer with more than 4 continuation bytes".into());
        }
    }
}

/// An HPACK string literal (RFC 7541 Section 5.2): Huffman or plain, length-prefixed.
fn string(block: &[u8], at: &mut usize) -> Result<String, String> {
    let huffman_coded = *block.get(*at).ok_or("a truncated HPACK string")? & 0x80 != 0;
    let (len, next) = integer(block, *at, 7)?;
    let start = next;
    let end = start
        .checked_add(len)
        .ok_or("an HPACK string length that overflows")?;
    let bytes = block.get(start..end).ok_or("a truncated HPACK string")?;
    *at = end;
    let raw = if huffman_coded {
        huffman::decode(bytes)?
    } else {
        bytes.to_vec()
    };
    String::from_utf8(raw).map_err(|_| "a header value that is not UTF-8".to_string())
}

/// Encodes header fields as literal-without-indexing, plain text: valid for every peer and
/// obviously correct to read.
pub(crate) fn encode(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields {
        // 0x00: literal without indexing, new name.
        out.push(0x00);
        encode_string(&mut out, name);
        encode_string(&mut out, value);
    }
    out
}

fn encode_string(out: &mut Vec<u8>, text: &str) {
    let bytes = text.as_bytes();
    // Length with a 7-bit prefix, continuation bytes for 127 and above.
    if bytes.len() < 127 {
        out.push(bytes.len() as u8);
    } else {
        out.push(127);
        let mut rest = bytes.len() - 127;
        while rest >= 128 {
            out.push((rest as u8 & 0x7f) | 0x80);
            rest >>= 7;
        }
        out.push(rest as u8);
    }
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rfc_request_without_huffman_decodes() {
        // RFC 7541 C.3.1: GET http://www.example.com/ with three fields.
        let block = [
            0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70,
            0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
        ];
        let mut decoder = Decoder::default();
        let fields = decoder.decode(&block).unwrap();
        assert_eq!(
            fields,
            vec![
                (":method".to_string(), "GET".to_string()),
                (":scheme".to_string(), "http".to_string()),
                (":path".to_string(), "/".to_string()),
                (":authority".to_string(), "www.example.com".to_string()),
            ]
        );
    }

    #[test]
    fn the_rfc_request_with_huffman_decodes() {
        // RFC 7541 C.4.1.
        let block = [
            0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab,
            0x90, 0xf4, 0xff,
        ];
        let mut decoder = Decoder::default();
        let fields = decoder.decode(&block).unwrap();
        assert_eq!(
            fields[3],
            (":authority".to_string(), "www.example.com".to_string())
        );
    }

    #[test]
    fn the_rfc_second_request_indexes_the_dynamic_table() {
        // C.3.1 first (which inserts `:authority: www.example.com` as dynamic entry 1), then
        // C.3.2, whose `be` (index 62) names that entry.
        let mut decoder = Decoder::default();
        let first = [
            0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70,
            0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
        ];
        let first_fields = decoder.decode(&first).unwrap();
        assert_eq!(
            first_fields[3],
            (":authority".to_string(), "www.example.com".to_string())
        );
        let second = [
            0x82, 0x86, 0x84, 0xbe, 0x58, 0x08, 0x6e, 0x6f, 0x2d, 0x63, 0x61, 0x63, 0x68, 0x65,
        ];
        let fields = decoder.decode(&second).unwrap();
        assert_eq!(
            fields[3],
            (":authority".to_string(), "www.example.com".to_string())
        );
        assert_eq!(
            fields[4],
            ("cache-control".to_string(), "no-cache".to_string())
        );
    }

    #[test]
    fn our_own_encoding_round_trips_through_our_own_decoder() {
        let fields = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/a?b=c"),
            ("user-agent", "NetworkScope/0.6"),
        ];
        let block = encode(&fields);
        let mut decoder = Decoder::default();
        let decoded = decoder.decode(&block).unwrap();
        let expected: Vec<Field> = fields
            .iter()
            .map(|(a, b)| ((*a).to_string(), (*b).to_string()))
            .collect();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn a_size_update_after_a_field_and_an_oversized_table_are_refused() {
        let mut decoder = Decoder::default();
        // 0x20 | 0: a table size update to 0, after an indexed field.
        assert!(decoder.decode(&[0x82, 0x20]).is_err());
        // 0x3f 0xe1 0x1f: a size of 4096 + ... above the allowed 4096.
        assert!(decoder.decode(&[0x3f, 0xe2, 0x1f]).is_err());
    }

    #[test]
    fn two_leading_table_size_updates_are_allowed_but_a_third_is_not() {
        // RFC 7541 Section 4.2: a shrink followed by the new size is legal before the first field.
        let mut decoder = Decoder::default();
        // 0x20 -> size 0; 0x3f 0x61 -> size 128; 0x88 -> indexed `:status: 200`.
        let fields = decoder.decode(&[0x20, 0x3f, 0x61, 0x88]).unwrap();
        assert_eq!(fields, vec![(":status".to_string(), "200".to_string())]);
        // A third update at the start of a block is a protocol error.
        let mut decoder = Decoder::default();
        assert!(decoder.decode(&[0x20, 0x20, 0x20, 0x88]).is_err());
    }

    #[test]
    fn an_index_outside_the_tables_is_refused() {
        let mut decoder = Decoder::default();
        // 0xff 0x00: index 127 + 0, far beyond the static table with an empty dynamic one.
        assert!(decoder.decode(&[0xff, 0x00]).is_err());
    }
}
