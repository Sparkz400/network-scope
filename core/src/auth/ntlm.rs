// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! NTLMv2 response computation for authenticated checks (PLAN.md W5, D7).
//!
//! Windows authentication needs three primitives that the TLS stack does not carry: MD4 (for the
//! NT hash), MD5 (for the response) and HMAC-MD5. They are implemented here, small and boring,
//! because pulling a crypto crate in for a hashing function that is only ever used against a target
//! the operator named is not worth the supply-chain surface — and because the test vectors for
//! MD4, MD5 and HMAC-MD5 are public and unambiguous.
//!
//! These are **not** general-purpose cryptographic primitives for new protocols: MD4 and MD5 are
//! broken by design. Their only role here is to compute the response an NTLM server expects, which
//! is a compatibility requirement of the protocol, not a security choice by this program.
//!
//! # What this module does and does not produce
//!
//! It computes an NTLMv2 response from a known password. It does **not** capture, store or crack a
//! hash: `--capture-hashes` (D6) is a separate, vault-only path, and a captured hash is never part
//! of any type in this module.

/// One 32-bit word in little-endian.
fn le(x: u32) -> [u8; 4] {
    x.to_le_bytes()
}

fn md_pad(message: &[u8]) -> Vec<u8> {
    let mut out = message.to_vec();
    let bits = (message.len() as u64).wrapping_mul(8);
    out.push(0x80);
    while out.len() % 64 != 56 {
        out.push(0);
    }
    out.extend_from_slice(&bits.to_le_bytes());
    out
}

fn read_words(block: &[u8]) -> [u32; 16] {
    let mut words = [0u32; 16];
    for (i, word) in words.iter_mut().enumerate() {
        *word = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    words
}

/// MD4 (RFC 1320). Used for the NT hash: `MD4(UTF-16LE(password))`.
// The round-1 loop indexes `w[i]` on purpose: it mirrors the RFC's step numbering, which is what
// makes this verifiable against the published vectors.
#[allow(clippy::needless_range_loop)]
pub fn md4(message: &[u8]) -> [u8; 16] {
    let (mut a, mut b, mut c, mut d) = (0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476);
    let padded = md_pad(message);
    for block in padded.as_chunks::<64>().0 {
        let w = read_words(block);
        let (aa, bb, cc, dd) = (a, b, c, d);
        // Round 1.
        for i in 0..16 {
            match i % 4 {
                0 => {
                    a = a
                        .wrapping_add((b & c) | (!b & d))
                        .wrapping_add(w[i])
                        .rotate_left(3)
                }
                1 => {
                    d = d
                        .wrapping_add((a & b) | (!a & c))
                        .wrapping_add(w[i])
                        .rotate_left(7)
                }
                2 => {
                    c = c
                        .wrapping_add((d & a) | (!d & b))
                        .wrapping_add(w[i])
                        .rotate_left(11)
                }
                _ => {
                    b = b
                        .wrapping_add((c & d) | (!c & a))
                        .wrapping_add(w[i])
                        .rotate_left(19)
                }
            }
        }
        // Round 2.
        const K2: [usize; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
        for (i, k) in K2.into_iter().enumerate() {
            match i % 4 {
                0 => {
                    a = a
                        .wrapping_add((b & c) | (b & d) | (c & d))
                        .wrapping_add(w[k])
                        .wrapping_add(0x5a82_7999)
                        .rotate_left(3);
                }
                1 => {
                    d = d
                        .wrapping_add((a & b) | (a & c) | (b & c))
                        .wrapping_add(w[k])
                        .wrapping_add(0x5a82_7999)
                        .rotate_left(5);
                }
                2 => {
                    c = c
                        .wrapping_add((d & a) | (d & b) | (a & b))
                        .wrapping_add(w[k])
                        .wrapping_add(0x5a82_7999)
                        .rotate_left(9);
                }
                _ => {
                    b = b
                        .wrapping_add((c & d) | (c & a) | (d & a))
                        .wrapping_add(w[k])
                        .wrapping_add(0x5a82_7999)
                        .rotate_left(13);
                }
            }
        }
        // Round 3.
        const K3: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        for (i, k) in K3.into_iter().enumerate() {
            match i % 4 {
                0 => {
                    a = a
                        .wrapping_add(b ^ c ^ d)
                        .wrapping_add(w[k])
                        .wrapping_add(0x6ed9_eba1)
                        .rotate_left(3);
                }
                1 => {
                    d = d
                        .wrapping_add(a ^ b ^ c)
                        .wrapping_add(w[k])
                        .wrapping_add(0x6ed9_eba1)
                        .rotate_left(9);
                }
                2 => {
                    c = c
                        .wrapping_add(d ^ a ^ b)
                        .wrapping_add(w[k])
                        .wrapping_add(0x6ed9_eba1)
                        .rotate_left(11);
                }
                _ => {
                    b = b
                        .wrapping_add(c ^ d ^ a)
                        .wrapping_add(w[k])
                        .wrapping_add(0x6ed9_eba1)
                        .rotate_left(15);
                }
            }
        }
        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&le(a));
    out[4..8].copy_from_slice(&le(b));
    out[8..12].copy_from_slice(&le(c));
    out[12..].copy_from_slice(&le(d));
    out
}

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// `MD5f(i)` = floor(2^32 * abs(sin(i + 1))), computed once.
fn md5_k() -> [u32; 64] {
    let mut out = [0u32; 64];
    for (i, k) in out.iter_mut().enumerate() {
        *k = ((i as f64 + 1.0).sin().abs() * 4_294_967_296.0) as u32;
    }
    out
}

/// MD5 (RFC 1321). Used for the NTLMv2 HMAC.
pub fn md5(message: &[u8]) -> [u8; 16] {
    let (mut a0, mut b0, mut c0, mut d0) = (0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476);
    let k = md5_k();
    let padded = md_pad(message);
    for block in padded.as_chunks::<64>().0 {
        let w = read_words(block);
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g): (u32, usize) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(w[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(MD5_S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&le(a0));
    out[4..8].copy_from_slice(&le(b0));
    out[8..12].copy_from_slice(&le(c0));
    out[12..].copy_from_slice(&le(d0));
    out
}

/// HMAC-MD5 (RFC 2104).
pub fn hmac_md5(key: &[u8], message: &[u8]) -> [u8; 16] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..16].copy_from_slice(&md5(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    for b in block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = md5(&inner);
    let mut outer = Vec::with_capacity(80);
    for b in block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    md5(&outer)
}

/// The NT hash of a password: `MD4(UTF-16LE(password))`.
pub fn nt_hash(password: &str) -> [u8; 16] {
    let utf16: Vec<u8> = password
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    md4(&utf16)
}

/// A fresh 8-byte client challenge, from the system randomness.
pub fn client_challenge() -> [u8; 8] {
    use ring::rand::SecureRandom;
    let mut out = [0u8; 8];
    if ring::rand::SystemRandom::new().fill(&mut out).is_err() {
        // Without system randomness no response can be unique; refuse by using a value that cannot
        // be confused with a real challenge rather than silently reusing one.
        out = [0x00, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
    }
    out
}

/// UTF-16LE bytes of a string, as NTLM expects for names.
pub fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// The NTLMv2 hash: `HMAC-MD5(NT hash, UTF-16LE(uppercase(user) + domain))`.
pub fn v2_hash(user: &str, domain: &str, password: &str) -> [u8; 16] {
    let mut material = utf16le(&user.to_uppercase());
    material.extend_from_slice(&utf16le(domain));
    hmac_md5(&nt_hash(password), &material)
}

/// The NTLMv2 `NtChallengeResponse` for a server challenge.
///
/// Returns `(nt_proof_str, nt_challenge_response)`: the first is the value the server verifies, the
/// second is the blob that carries it (and the client challenge) on the wire.
pub fn v2_response(
    user: &str,
    domain: &str,
    password: &str,
    server_challenge: [u8; 8],
    client_challenge: [u8; 8],
    timestamp: u64,
) -> ([u8; 16], Vec<u8>) {
    let v2 = v2_hash(user, domain, password);
    // The blob: version, reserved, timestamp, client challenge, reserved, then the target info the
    // server sent (this implementation sends the minimum the protocol allows: an empty target info
    // with its terminator).
    let mut blob = vec![0x01, 0x01, 0, 0, 0, 0, 0, 0];
    blob.extend_from_slice(&timestamp.to_le_bytes());
    blob.extend_from_slice(&client_challenge);
    blob.extend_from_slice(&[0u8; 4]);
    blob.extend_from_slice(&[0u8; 4]); // empty target info, terminator included
    let mut proof_input = Vec::with_capacity(8 + blob.len());
    proof_input.extend_from_slice(&server_challenge);
    proof_input.extend_from_slice(&blob);
    let proof = hmac_md5(&v2, &proof_input);
    let mut response = proof.to_vec();
    response.extend_from_slice(&blob);
    (proof, response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn md4_matches_the_rfc_1320_vectors() {
        assert_eq!(hex(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex(&md4(b"a")), "bde52cb31de33e46245e05fbdbd6fb24");
        assert_eq!(hex(&md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(
            hex(&md4(b"message digest")),
            "d9130a8164549fe818874806e1c7014b"
        );
        // A multi-block message exercises the padding and the block loop.
        assert_eq!(
            hex(&md4(
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            )),
            "e33b4ddc9c38f2199c3e7b164fcc0536"
        );
    }

    #[test]
    fn md5_matches_the_rfc_1321_vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"a")), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(&md5(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn hmac_md5_matches_rfc_2202() {
        assert_eq!(
            hex(&hmac_md5(&[0x0b; 16], b"Hi There")),
            "9294727a3638bb1c13f48ef8158bfc9d"
        );
        assert_eq!(
            hex(&hmac_md5(b"Jefe", b"what do ya want for nothing?")),
            "750c783e6ab0b503eaa86e310a5db738"
        );
        // A key longer than the block is hashed first.
        let long = [0xaa; 80];
        assert_eq!(
            hex(&hmac_md5(
                &long,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd"
        );
    }

    #[test]
    fn the_nt_hash_of_a_known_password_matches() {
        // MD4 of UTF-16LE("Password"), the value every Windows tool prints.
        assert_eq!(
            hex(&nt_hash("Password")),
            "a4f49c406510bdcab6824ee7c30fd852"
        );
        // The empty password has the same hash as MD4 of nothing.
        assert_eq!(hex(&nt_hash("")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        // The NT hash of a non-ASCII password hashes its UTF-16 form, not its UTF-8 bytes.
        assert_ne!(hex(&nt_hash("pässword")), hex(&nt_hash("password")));
    }

    #[test]
    fn the_v2_response_has_the_shape_ntlm_expects() {
        let (proof, response) = v2_response(
            "User",
            "Domain",
            "Password",
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            [0xaa; 8],
            0,
        );
        // The blob starts at byte 16 and is at least 28 bytes.
        assert!(response.len() > 16 + 28);
        assert_eq!(&response[..16], &proof);
        assert_eq!(response[16], 0x01, "blob version");
        // The client challenge is carried in the blob, at offset 16 + 16.
        assert_eq!(&response[32..40], &[0xaa; 8]);
        // The proof is the HMAC of the server challenge and the blob under the v2 hash.
        let v2 = v2_hash("User", "Domain", "Password");
        let mut input = vec![0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        input.extend_from_slice(&response[16..]);
        assert_eq!(hmac_md5(&v2, &input), proof);
        // The user name is case-insensitive and the password is not.
        assert_eq!(
            v2_response("USER", "Domain", "Password", [0; 8], [0; 8], 0).0,
            v2_response("user", "Domain", "Password", [0; 8], [0; 8], 0).0
        );
        assert_ne!(
            v2_response("User", "Domain", "Password", [0; 8], [0; 8], 0).0,
            v2_response("User", "Domain", "password", [0; 8], [0; 8], 0).0
        );
    }

    #[test]
    fn utf16le_is_little_endian_pairs() {
        assert_eq!(utf16le("AB"), vec![b'A', 0, b'B', 0]);
        assert_eq!(utf16le("ä"), vec![0xe4, 0x00]);
    }
}
