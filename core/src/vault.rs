// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! Engagement containers (PLAN.md W12): one encrypted file per engagement, with a tier that
//! decides how much of it is actually inside.
//!
//! The inventory this tool builds is the best target map in the building — who the domain
//! controller is, which OT endpoints accept writes, which certificates expire, who owns what. A
//! vault is how that leaves a laptop without becoming the incident.
//!
//! # Format
//!
//! ```text
//! preamble (120 bytes)
//!   magic "NSCV" | version | tier | capture point (/reserved)
//!   engagement id (16) | created (i64) | expires (i64) | pbkdf2 iterations (u32) | salt (16)
//!   sealed data key: nonce (12) | ChaCha20-Poly1305(key, 32 + tag 16)
//! body
//!   repeated: u32 ciphertext length | ciphertext chunk
//! ```
//!
//! The key encryption key is PBKDF2-HMAC-SHA256 over the passphrase and the header salt; the data
//! key is random per container and is what actually encrypts the body. The header is the
//! associated data for the key wrap, so editing the tier or the engagement id breaks the wrap
//! instead of silently downgrading the container. Each chunk is bound to the engagement id, its
//! index and the tier, so a chunk cannot be moved between containers or reordered.
//!
//! # Tiers
//!
//! The tier is a **projection before encryption**, not a promise about what someone does with the
//! file afterwards:
//!
//! | Tier | Content | File names |
//! | --- | --- | --- |
//! | 0 | every file, byte for byte | yes |
//! | 1 | UTF-8 files with MAC addresses redacted; a binary file is refused | yes |
//! | 2 | metadata and SHA-256 only (structural) | yes |
//! | 3 | SHA-256 only (attestation) | no |
//!
//! Tier 1 refuses a binary file instead of pretending to redact it: a SQLite image cannot have its
//! addresses scrubbed by a regex, so the honest answer is to export it at tier 2 or keep it at
//! tier 0 deliberately.
use ring::{
    aead, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};

const MAGIC: &[u8; 4] = b"NSCV";
const VERSION: u8 = 1;
/// Header bytes 0..60, then the sealed key.
const HEADER_LEN: usize = 60;
const KEY_WRAP_LEN: usize = 12 + 32 + 16;
const PREAMBLE: usize = HEADER_LEN + KEY_WRAP_LEN;
const CHUNK: usize = 1 << 20;
/// Refuses to seal an engagement bigger than this: the plaintext is assembled in memory so the
/// manifest and the bodies are sealed together.
pub const MAX_PAYLOAD: usize = 512 << 20;
/// PBKDF2 iterations. Deliberately high enough to be a real cost on a laptop and low enough that a
/// 40 MB engagement still seals in about a second.
pub const ITERATIONS: u32 = 400_000;

/// How much of the engagement the container carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tier {
    /// Everything.
    #[serde(rename = "0")]
    T0,
    /// Text with MAC addresses redacted; binaries refused.
    #[serde(rename = "1")]
    T1,
    /// Metadata and hashes only.
    #[serde(rename = "2")]
    T2,
    /// Hashes only, without names.
    #[serde(rename = "3")]
    T3,
}

impl Tier {
    pub const ALL: [Self; 4] = [Self::T0, Self::T1, Self::T2, Self::T3];
    pub const fn id(self) -> &'static str {
        match self {
            Self::T0 => "0",
            Self::T1 => "1",
            Self::T2 => "2",
            Self::T3 => "3",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.id() == text.trim())
    }
    pub const fn describe(self) -> &'static str {
        match self {
            Self::T0 => "full content",
            Self::T1 => "text with MAC addresses redacted; binaries refused",
            Self::T2 => "metadata and SHA-256 only",
            Self::T3 => "SHA-256 only, no names",
        }
    }
    const fn code(self) -> u8 {
        match self {
            Self::T0 => 0,
            Self::T1 => 1,
            Self::T2 => 2,
            Self::T3 => 3,
        }
    }
    const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::T0),
            1 => Some(Self::T1),
            2 => Some(Self::T2),
            3 => Some(Self::T3),
            _ => None,
        }
    }
    /// True when file bytes are stored at all.
    pub const fn stores_content(self) -> bool {
        matches!(self, Self::T0 | Self::T1)
    }
    /// True when file names are kept.
    pub const fn keeps_names(self) -> bool {
        !matches!(self, Self::T3)
    }
}

/// What the caller asks for when sealing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealOptions {
    pub tier: Tier,
    /// A name for the engagement (shown in reports and on open).
    pub engagement: String,
    /// Unix seconds, or `None` for no expiry. Expiry is a policy statement, not cryptography: the
    /// container does not become unreadable, it becomes out of contract.
    pub expires: Option<i64>,
}

/// The part of the container that is readable without the passphrase: enough to say what it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub engagement: String,
    pub tier: Tier,
    pub created: i64,
    pub expires: Option<i64>,
    pub iterations: u32,
    /// First 16 hex characters of the SHA-256 of the whole file, filled in by `seal`.
    pub digest: String,
    pub bytes: u64,
}

/// One file in a container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub size: u64,
    pub sha256: String,
    /// False when the tier does not store the bytes.
    pub stored: bool,
}

/// The manifest that is sealed inside the container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub engagement: String,
    pub tier: Tier,
    pub created: i64,
    pub expires: Option<i64>,
    pub files: Vec<FileEntry>,
}

/// What `open` returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub header: Header,
    pub manifest: Manifest,
    /// The stored files, in manifest order; empty for tiers 2 and 3.
    pub files: Vec<(String, Vec<u8>)>,
}

/// What `seal` returns.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub header: Header,
    /// SHA-256 of the container bytes.
    pub sha256: String,
    /// Files that were listed, and how many of them carry content.
    pub files: usize,
    pub stored: usize,
}

/// What `shred` returns: the proof that the key, not the bits, was destroyed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShredReceipt {
    pub path: String,
    pub bytes: u64,
    /// SHA-256 of the container before it was overwritten.
    pub pre_sha256: String,
    /// SHA-256 of the random overwrite, so an auditor can tell the step happened.
    pub overwrite_sha256: String,
    /// Says plainly what the receipt does and does not prove.
    pub note: String,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(64);
    for b in ring::digest::digest(&ring::digest::SHA256, bytes).as_ref() {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| "no system randomness available".to_string())?;
    Ok(out)
}

fn derive_kek(passphrase: &str, salt: &[u8], iterations: u32) -> Result<[u8; 32], String> {
    let iterations = std::num::NonZeroU32::new(iterations)
        .ok_or("the iteration count must be at least 1".to_string())?;
    let mut key = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        passphrase.as_bytes(),
        &mut key,
    );
    Ok(key)
}

fn aead_key(bytes: &[u8]) -> Result<aead::LessSafeKey, String> {
    let unbound = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, bytes)
        .map_err(|_| "the key is the wrong length".to_string())?;
    Ok(aead::LessSafeKey::new(unbound))
}

/// AAD for one chunk: engagement id is not stable across renames, so bind the tier and the index
/// and the header digest instead.
fn chunk_aad(tier: Tier, index: u64, header_digest: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(1 + 8 + 8);
    aad.push(tier.code());
    aad.extend_from_slice(&index.to_le_bytes());
    aad.extend_from_slice(&header_digest[..8]);
    aad
}

/// Seals `files` into `out`.
pub fn seal(
    files: &[PathBuf],
    out: &Path,
    passphrase: &str,
    options: &SealOptions,
) -> Result<Receipt, String> {
    let mut named: Vec<(String, Vec<u8>)> = vec![];
    for (index, path) in files.iter().enumerate() {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("file-{index}"));
        named.push((name, bytes));
    }
    seal_memory(&named, out, passphrase, options)
}

/// Seals in-memory entries into `out`: the path for content that must never touch the disk
/// unencrypted (a captured credential blob, for instance).
pub fn seal_memory(
    named: &[(String, Vec<u8>)],
    out: &Path,
    passphrase: &str,
    options: &SealOptions,
) -> Result<Receipt, String> {
    if passphrase.is_empty() {
        return Err("The passphrase must not be empty".into());
    }
    let created = now();
    let salt: [u8; 16] = random()?;
    let iterations = ITERATIONS;

    // Work out the manifest and the plaintext bodies, applying the tier.
    let mut entries = vec![];
    let mut bodies: Vec<Vec<u8>> = vec![];
    let mut total = 0usize;
    for (index, (name, bytes)) in named.iter().enumerate() {
        let bytes = bytes.clone();
        let name = if options.tier.keeps_names() {
            name.clone()
        } else {
            format!("file-{index}")
        };
        let size = bytes.len() as u64;
        let sha256 = sha256_hex(&bytes);
        let mut stored = Vec::new();
        if options.tier.stores_content() {
            match options.tier {
                Tier::T0 => stored = bytes.clone(),
                Tier::T1 => {
                    let text = std::str::from_utf8(&bytes).map_err(|_| {
                        format!(
                            "{name} is not UTF-8 text, so tier 1 cannot redact it; seal it at tier 0 \
                             deliberately or export it at tier 2"
                        )
                    })?;
                    stored = redact_macs(text).into_bytes();
                }
                Tier::T2 | Tier::T3 => unreachable!("stores_content excludes these tiers"),
            }
        }
        total += stored.len();
        if total > MAX_PAYLOAD {
            return Err(format!(
                "the engagement is larger than {} MiB; seal fewer files per container",
                MAX_PAYLOAD >> 20
            ));
        }
        entries.push(FileEntry {
            name,
            size,
            sha256,
            stored: options.tier.stores_content(),
        });
        bodies.push(stored);
    }

    let manifest = Manifest {
        engagement: options.engagement.clone(),
        tier: options.tier,
        created,
        expires: options.expires,
        files: entries,
    };
    let manifest_json = serde_json::to_vec(&manifest)
        .map_err(|e| format!("the manifest could not be built: {e}"))?;
    // The plaintext body of the container: manifest length, manifest, then every stored body.
    let mut plain = Vec::with_capacity(total + manifest_json.len() + 12);
    plain.extend_from_slice(b"NSVAULT1");
    plain.extend_from_slice(&(manifest_json.len() as u32).to_le_bytes());
    plain.extend_from_slice(&manifest_json);
    for (entry, body) in manifest.files.iter().zip(&bodies) {
        if entry.stored {
            plain.extend_from_slice(body);
        }
    }

    // Header, then the sealed data key.
    let header = Header {
        engagement: options.engagement.clone(),
        tier: options.tier,
        created,
        expires: options.expires,
        iterations,
        digest: String::new(),
        bytes: 0,
    };
    let header_bytes = header_bytes(&header, &salt);
    let kek = derive_kek(passphrase, &salt, iterations)?;
    let dek: [u8; 32] = random()?;
    let kek_key = aead_key(&kek)?;
    let wrap_nonce_bytes: [u8; 12] = random()?;
    let wrap_nonce = aead::Nonce::assume_unique_for_key(wrap_nonce_bytes);
    let mut wrapped = dek.to_vec();
    kek_key
        .seal_in_place_append_tag(wrap_nonce, aead::Aad::from(&header_bytes), &mut wrapped)
        .map_err(|_| "the data key could not be sealed".to_string())?;

    let header_digest = ring::digest::digest(&ring::digest::SHA256, &header_bytes);
    let dek_key = aead_key(&dek)?;
    let mut body = Vec::new();
    for (index, chunk) in plain.chunks(CHUNK).enumerate() {
        let mut sealed = chunk.to_vec();
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&(index as u64).to_le_bytes());
        dek_key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(chunk_aad(
                    options.tier,
                    index as u64,
                    header_digest.as_ref(),
                )),
                &mut sealed,
            )
            .map_err(|_| "a chunk could not be sealed".to_string())?;
        body.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        body.extend_from_slice(&sealed);
    }

    let mut out_bytes = Vec::with_capacity(PREAMBLE + body.len());
    out_bytes.extend_from_slice(&header_bytes);
    out_bytes.extend_from_slice(&wrap_nonce_bytes);
    out_bytes.extend_from_slice(&wrapped);
    out_bytes.extend_from_slice(&body);
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let mut file = std::fs::File::create(out).map_err(|e| format!("{}: {e}", out.display()))?;
    file.write_all(&out_bytes)
        .map_err(|e| format!("{}: {e}", out.display()))?;

    let digest = sha256_hex(&out_bytes);
    let mut receipt_header = header.clone();
    receipt_header.digest = digest[..16].to_string();
    receipt_header.bytes = out_bytes.len() as u64;
    let stored = manifest.files.iter().filter(|f| f.stored).count();
    Ok(Receipt {
        header: receipt_header,
        sha256: digest,
        files: manifest.files.len(),
        stored,
    })
}

/// Reads the header of a container without the passphrase. `None` when the file is not a vault.
pub fn read_header(path: &Path) -> Result<Header, String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut preamble = [0u8; PREAMBLE];
    file.read_exact(&mut preamble)
        .map_err(|_| "the file is too short to be a Network Scope vault".to_string())?;
    if &preamble[..4] != MAGIC {
        return Err("not a Network Scope vault (bad magic)".into());
    }
    if preamble[4] != VERSION {
        return Err(format!(
            "vault version {} is newer than this program understands",
            preamble[4]
        ));
    }
    let tier = Tier::from_code(preamble[5]).ok_or("the vault names an unknown tier".to_string())?;
    let created = i64::from_le_bytes(preamble[24..32].try_into().unwrap());
    let expires_raw = i64::from_le_bytes(preamble[32..40].try_into().unwrap());
    let iterations = u32::from_le_bytes(preamble[40..44].try_into().unwrap());
    let metadata = std::fs::metadata(path).map_err(|e| e.to_string())?;
    Ok(Header {
        engagement: String::new(),
        tier,
        created,
        expires: (expires_raw != 0).then_some(expires_raw),
        iterations,
        digest: sha256_hex(&std::fs::read(path).map_err(|e| e.to_string())?)[..16].to_string(),
        bytes: metadata.len(),
    })
}

fn header_bytes(header: &Header, salt: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(header.tier.code());
    out.extend_from_slice(&[0, 0]); // reserved
    // The engagement id is derived from the name, so it is stable for a given engagement.
    let id = ring::digest::digest(&ring::digest::SHA256, header.engagement.as_bytes());
    out.extend_from_slice(&id.as_ref()[..16]);
    out.extend_from_slice(&header.created.to_le_bytes());
    out.extend_from_slice(&header.expires.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&header.iterations.to_le_bytes());
    out.extend_from_slice(salt);
    debug_assert_eq!(out.len(), HEADER_LEN);
    out
}

/// Opens a container. The passphrase is the only secret.
pub fn open(path: &Path, passphrase: &str) -> Result<Opened, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() < PREAMBLE {
        return Err("the file is too short to be a Network Scope vault".into());
    }
    if &bytes[..4] != MAGIC {
        return Err("not a Network Scope vault (bad magic)".into());
    }
    if bytes[4] != VERSION {
        return Err(format!(
            "vault version {} is newer than this program understands",
            bytes[4]
        ));
    }
    let tier = Tier::from_code(bytes[5]).ok_or("the vault names an unknown tier".to_string())?;
    let created = i64::from_le_bytes(bytes[24..32].try_into().unwrap());
    let expires_raw = i64::from_le_bytes(bytes[32..40].try_into().unwrap());
    let iterations = u32::from_le_bytes(bytes[40..44].try_into().unwrap());
    let salt: [u8; 16] = bytes[44..60]
        .try_into()
        .map_err(|_| "the vault header is truncated".to_string())?;
    let header_slice = &bytes[..HEADER_LEN];
    let wrap_nonce_bytes: [u8; 12] = bytes[60..72]
        .try_into()
        .map_err(|_| "the vault header is truncated".to_string())?;
    let wrapped = &bytes[72..PREAMBLE];

    let kek = derive_kek(passphrase, &salt, iterations)?;
    let kek_key = aead_key(&kek)?;
    let mut dek = wrapped.to_vec();
    let dek_plain = kek_key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(wrap_nonce_bytes),
            aead::Aad::from(header_slice),
            &mut dek,
        )
        .map_err(|_| "wrong passphrase, or the vault header was modified".to_string())?;
    let dek_key = aead_key(dek_plain)?;

    let header_digest = ring::digest::digest(&ring::digest::SHA256, header_slice);
    let mut plain = Vec::new();
    let mut at = PREAMBLE;
    let mut index = 0u64;
    while at + 4 <= bytes.len() {
        let len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        at += 4;
        if at + len > bytes.len() {
            return Err("a chunk is truncated: the vault was modified".into());
        }
        let mut chunk = bytes[at..at + len].to_vec();
        at += len;
        let chunk_plain = dek_key
            .open_in_place(
                aead::Nonce::assume_unique_for_key({
                    let mut nonce = [0u8; 12];
                    nonce[4..].copy_from_slice(&index.to_le_bytes());
                    nonce
                }),
                aead::Aad::from(chunk_aad(tier, index, header_digest.as_ref())),
                &mut chunk,
            )
            .map_err(|_| {
                "a chunk failed its integrity check: the vault was modified".to_string()
            })?;
        plain.extend_from_slice(chunk_plain);
        index += 1;
    }
    if plain.len() < 8 || &plain[..8] != b"NSVAULT1" {
        return Err("the sealed payload is not a Network Scope manifest".into());
    }
    let manifest_len = u32::from_le_bytes(
        plain[8..12]
            .try_into()
            .map_err(|_| "the manifest is truncated".to_string())?,
    ) as usize;
    let manifest: Manifest = serde_json::from_slice(
        plain
            .get(12..12 + manifest_len)
            .ok_or("the manifest is truncated")?,
    )
    .map_err(|e| format!("the manifest could not be read: {e}"))?;
    let mut rest = &plain[12 + manifest_len..];
    let mut files = vec![];
    for entry in &manifest.files {
        if entry.stored {
            let size = entry.size as usize;
            if rest.len() < size {
                return Err("a stored file is truncated: the vault was modified".into());
            }
            files.push((entry.name.clone(), rest[..size].to_vec()));
            rest = &rest[size..];
        }
    }
    let header = Header {
        engagement: manifest.engagement.clone(),
        tier,
        created,
        expires: (expires_raw != 0).then_some(expires_raw),
        iterations,
        digest: sha256_hex(&bytes)[..16].to_string(),
        bytes: bytes.len() as u64,
    };
    Ok(Opened {
        header,
        manifest,
        files,
    })
}

/// Like [`open`], but keeps nothing: the container decrypts and every chunk verifies, or it does
/// not.
pub fn verify(path: &Path, passphrase: &str) -> Result<Header, String> {
    let opened = open(path, passphrase)?;
    Ok(opened.header)
}

/// What a passphrase rotation produced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotation {
    /// Files carried over (all of the manifest's entries, stored or not).
    pub files: usize,
    /// The digest of the new container.
    pub digest: String,
    /// The digest of the container that was replaced.
    pub previous: String,
}

/// One file an engagement left outside its container.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Stray {
    /// Path as the caller gave it (relative to the engagement directory).
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

/// What `close` found and did.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CloseReport {
    pub container: String,
    pub engagement: String,
    /// Files that were outside the container and are now inside it.
    pub sealed: Vec<Stray>,
    /// Files that were already inside with the same content: not sealed again.
    pub already_sealed: Vec<String>,
    /// Files left where they were, with the reason (a symlink, the container itself, a temp file).
    pub left: Vec<(String, String)>,
    /// Plaintext files overwritten and removed after the container was verified.
    pub shredded: usize,
    /// True when nothing plaintext is left in the directory.
    pub clean: bool,
    /// What this cannot claim.
    pub notes: Vec<String>,
}

/// How deep and how wide a stray hunt goes: an engagement directory is a working area, not a tree
/// to wander.
const MAX_DEPTH: usize = 8;
const MAX_ENTRIES: usize = 10_000;

/// Every regular file below `dir` that is not the container itself, up to [`MAX_ENTRIES`] and
/// [`MAX_DEPTH`]. Symlinks are reported, never followed: sealing through one would pull in a file
/// from outside the engagement.
///
/// The second list is what the hunt left alone, with the reason — the container, temp files and
/// symlinks.
/// The second half of [`strays`]'s result: what the hunt left alone and why.
pub type LeftAlone = Vec<(String, String)>;

pub fn strays(dir: &Path, container: &Path) -> Result<(Vec<Stray>, LeftAlone), String> {
    let container = absolute(container)?;
    let mut found = vec![];
    let mut left: Vec<(String, String)> = vec![];
    let mut pending = vec![(dir.to_path_buf(), 0usize)];
    let mut seen = 0usize;
    while let Some((at, depth)) = pending.pop() {
        if depth > MAX_DEPTH {
            left.push((at.display().to_string(), "below the depth limit".into()));
            continue;
        }
        let entries = std::fs::read_dir(&at).map_err(|e| format!("{}: {e}", at.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", at.display()))?;
            seen += 1;
            if seen > MAX_ENTRIES {
                return Err(format!(
                    "{} has more than {MAX_ENTRIES} entries; seal fewer files per engagement",
                    dir.display()
                ));
            }
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|e| format!("{}: {e}", path.display()))?;
            if kind.is_symlink() {
                left.push((
                    path.display().to_string(),
                    "a symlink is never followed: it could point outside the engagement".into(),
                ));
            } else if kind.is_dir() {
                pending.push((path, depth + 1));
            } else if kind.is_file() {
                let same = absolute(&path)? == container;
                if same {
                    left.push((path.display().to_string(), "the container itself".into()));
                } else if is_temp(&path) {
                    left.push((
                        path.display().to_string(),
                        "a temporary file, not engagement material".into(),
                    ));
                } else {
                    let bytes =
                        std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                    found.push(Stray {
                        path: path.display().to_string(),
                        bytes: bytes.len() as u64,
                        sha256: sha256_hex(&bytes),
                    });
                }
            } else {
                left.push((path.display().to_string(), "not a regular file".into()));
            }
        }
    }
    found.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((found, left))
}

fn absolute(path: &Path) -> Result<PathBuf, String> {
    std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// True for the names a working directory uses that are not engagement material.
fn is_temp(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    name.ends_with(".tmp")
        || name.ends_with(".new")
        || name.ends_with('~')
        || name == ".ds_store"
        || name == "thumbs.db"
        || name.starts_with('~')
}

/// Closes an engagement: every regular file below `dir` goes into the container at `container`
/// (created when it does not exist), and — unless `shred` is false — the plaintext originals are
/// overwritten and removed once the container has been verified.
///
/// The container is written beside the old one and swapped only after it verifies, so a failure
/// leaves the engagement as it was. `engagement` names the container when it is created; an
/// existing container keeps its own name, tier and expiry.
pub fn close(
    dir: &Path,
    container: &Path,
    passphrase: &str,
    engagement: &str,
    tier: Tier,
    shred: bool,
) -> Result<CloseReport, String> {
    let (found, left) = strays(dir, container)?;
    let mut notes = vec![
        "shredding overwrites the file once and removes it: it proves key destruction, not bit \
         destruction (SSD wear-levelling, snapshots and backups can retain ciphertext)"
            .to_string(),
    ];
    if found.is_empty() {
        // Nothing to seal: the directory is clean when no plaintext was left behind at all.
        let clean = left.iter().all(|(_, why)| why != "not a regular file");
        return Ok(CloseReport {
            container: container.display().to_string(),
            engagement: engagement.to_string(),
            sealed: vec![],
            already_sealed: vec![],
            left,
            shredded: 0,
            clean,
            notes,
        });
    }
    // Read what the container already holds, so closing twice does not duplicate entries.
    let (mut entries, header_tier, expires, name) = if container.exists() {
        let opened = open(container, passphrase)?;
        let entries: Vec<(String, Vec<u8>)> = opened
            .files
            .iter()
            .map(|(n, b)| (n.clone(), b.clone()))
            .collect();
        (
            entries,
            opened.manifest.tier,
            opened.manifest.expires,
            opened.manifest.engagement,
        )
    } else {
        (vec![], tier, None, engagement.to_string())
    };
    if !header_tier.stores_content() {
        return Err(format!(
            "the container is tier {}, which does not store file content: nothing can be sealed into it",
            header_tier.id()
        ));
    }
    let existing: std::collections::BTreeMap<String, String> = entries
        .iter()
        .map(|(n, b)| (n.clone(), sha256_hex(b)))
        .collect();
    let mut sealed = vec![];
    let mut already_sealed = vec![];
    for stray in &found {
        let bytes = std::fs::read(&stray.path).map_err(|e| format!("{}: {e}", stray.path))?;
        let base = Path::new(&stray.path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".into());
        if existing.get(&base) == Some(&stray.sha256) {
            already_sealed.push(base);
            continue;
        }
        // A name collision with different content keeps both, named by digest so the second is not
        // mistaken for the first.
        let name = if existing.contains_key(&base) {
            let stem = Path::new(&base)
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or(base.clone());
            format!("{stem}-{}.bin", &stray.sha256[..12.min(stray.sha256.len())])
        } else {
            base
        };
        entries.push((name, bytes));
        sealed.push(stray.clone());
    }
    if sealed.is_empty() {
        // Everything was already inside; only the shredding is left.
        let mut shredded = 0;
        if shred {
            for stray in &found {
                shred_file(Path::new(&stray.path))?;
                shredded += 1;
            }
        }
        let clean = strays(dir, container)?.0.is_empty();
        return Ok(CloseReport {
            container: container.display().to_string(),
            engagement: name,
            sealed,
            already_sealed,
            left,
            shredded,
            clean,
            notes,
        });
    }
    // Write beside the old container and swap after verifying, like `rotate`.
    let beside = container.with_extension("nsv.new");
    let options = SealOptions {
        tier: header_tier,
        engagement: name.clone(),
        expires,
    };
    seal_memory(&entries, &beside, passphrase, &options)?;
    let verified = open(&beside, passphrase).map_err(|e| {
        let _ = std::fs::remove_file(&beside);
        format!("the new container did not open: {e}")
    })?;
    for stray in &sealed {
        let present = verified
            .files
            .iter()
            .any(|(_, bytes)| sha256_hex(bytes) == stray.sha256);
        if !present {
            let _ = std::fs::remove_file(&beside);
            return Err(format!(
                "{}: sealed but not found in the new container",
                stray.path
            ));
        }
    }
    // Swap: the old container (when there was one) is replaced only now.
    std::fs::rename(&beside, container).map_err(|e| format!("{}: {e}", container.display()))?;
    let mut shredded = 0;
    if shred {
        for stray in &found {
            shred_file(Path::new(&stray.path))?;
            shredded += 1;
        }
    } else {
        notes.push("the plaintext files were kept (--keep-plaintext)".to_string());
    }
    let (remaining, _) = strays(dir, container)?;
    if !remaining.is_empty() {
        notes.push(format!(
            "{} plaintext file(s) are still in the directory",
            remaining.len()
        ));
    }
    Ok(CloseReport {
        container: container.display().to_string(),
        engagement: name,
        sealed,
        already_sealed,
        left,
        shredded,
        clean: remaining.is_empty(),
        notes,
    })
}

/// Overwrites one file with random bytes and removes it (the same guarantee as [`shred`], for a
/// plaintext file rather than a container).
fn shred_file(path: &Path) -> Result<(), String> {
    let receipt = shred(path)?;
    if receipt.bytes == 0 {
        // An empty file has nothing to overwrite; it is only removed.
        return Ok(());
    }
    Ok(())
}

/// Re-seals the container at `path` under `new_passphrase`, keeping its engagement, tier and expiry.
///
/// The old container is only replaced after the new one has been written **and verified** with its
/// new passphrase, and the old file is kept as `<path>.replaced` until that succeeds — a failed
/// rotation must leave a container that still opens with the old passphrase.
pub fn rotate(path: &Path, old_passphrase: &str, new_passphrase: &str) -> Result<Rotation, String> {
    if new_passphrase.is_empty() {
        return Err("The new passphrase must not be empty".into());
    }
    if old_passphrase == new_passphrase {
        return Err("The new passphrase is the old passphrase; nothing would change".into());
    }
    let opened = open(path, old_passphrase)?;
    let options = SealOptions {
        tier: opened.manifest.tier,
        engagement: opened.manifest.engagement.clone(),
        expires: opened.manifest.expires,
    };
    let named: Vec<(String, Vec<u8>)> = opened
        .manifest
        .files
        .iter()
        .map(|entry| {
            let body = opened
                .files
                .iter()
                .find(|(name, _)| name == &entry.name)
                .map(|(_, bytes)| bytes.clone())
                .unwrap_or_default();
            (entry.name.clone(), body)
        })
        .collect();
    let temporary = path.with_extension("nsvault.new");
    if temporary.exists() {
        std::fs::remove_file(&temporary).map_err(|e| format!("{}: {e}", temporary.display()))?;
    }
    let receipt = seal_memory(&named, &temporary, new_passphrase, &options)?;
    // The new container must open with its own passphrase before anything is replaced.
    verify(&temporary, new_passphrase).map_err(|e| {
        let _ = std::fs::remove_file(&temporary);
        format!("the rotated container did not verify ({e}); the old one is untouched")
    })?;
    let previous = path.with_extension("nsvault.replaced");
    if previous.exists() {
        std::fs::remove_file(&previous).map_err(|e| format!("{}: {e}", previous.display()))?;
    }
    std::fs::rename(path, &previous).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Err(e) = std::fs::rename(&temporary, path) {
        // Put the old container back: a failed rotation must not lose the engagement.
        let _ = std::fs::rename(&previous, path);
        return Err(format!("the new container could not be put in place: {e}"));
    }
    std::fs::remove_file(&previous).ok();
    Ok(Rotation {
        files: named.len(),
        digest: receipt.header.digest,
        previous: opened.header.digest,
    })
}

/// Overwrites the container with random bytes and removes it.
///
/// The receipt is about **key destruction**, not bit destruction: SSD wear-levelling, copy-on-write
/// filesystems and snapshots may retain the ciphertext. What the receipt proves is that the bytes
/// that were there were replaced once and that the file is gone; an auditor with a copy still needs
/// the passphrase.
pub fn shred(path: &Path) -> Result<ShredReceipt, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let pre = sha256_hex(&bytes);
    let mut overwrite = vec![0u8; bytes.len()];
    SystemRandom::new()
        .fill(&mut overwrite)
        .map_err(|_| "no system randomness available".to_string())?;
    let overwrite_sha = sha256_hex(&overwrite);
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        file.write_all(&overwrite)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    std::fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(ShredReceipt {
        path: path.display().to_string(),
        bytes: bytes.len() as u64,
        pre_sha256: pre,
        overwrite_sha256: overwrite_sha,
        note: "the file was overwritten once and removed; this proves key destruction, not bit \
               destruction (SSD wear-levelling, snapshots and backups may retain ciphertext)"
            .into(),
    })
}

/// Replaces MAC addresses in text with a stable placeholder, keeping the last octet's vendor bump
/// out of the export while leaving the text readable.
pub fn redact_macs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c.is_ascii_hexdigit() {
            // A MAC is six groups of two hex digits separated by : or -.
            if let Some(end) = mac_at(text, i) {
                out.push_str("XX:XX:XX:XX:XX:XX");
                while let Some((j, _)) = chars.peek() {
                    if *j < end {
                        chars.next();
                    } else {
                        break;
                    }
                }
                continue;
            }
        }
        out.push(c);
    }
    out
}

fn mac_at(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut i = start;
    for group in 0..6 {
        for _ in 0..2 {
            if i >= bytes.len() || !bytes[i].is_ascii_hexdigit() {
                return None;
            }
            i += 1;
        }
        if group < 5 {
            if i >= bytes.len() || !(bytes[i] == b':' || bytes[i] == b'-') {
                return None;
            }
            i += 1;
        }
    }
    // Do not redact a longer hex run that happens to look like a MAC prefix.
    if i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b':' || bytes[i] == b'-') {
        return None;
    }
    Some(i)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ns-vault-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn options(tier: Tier) -> SealOptions {
        SealOptions {
            tier,
            engagement: "acme-q4".into(),
            expires: None,
        }
    }

    #[test]
    fn a_tier_zero_container_round_trips() {
        let d = dir("roundtrip");
        let a = d.join("a.txt");
        let b = d.join("b.bin");
        std::fs::write(&a, b"host 10.0.0.5 mac 00:11:22:33:44:55\n").unwrap();
        std::fs::write(&b, [0u8, 1, 2, 3, 0xff]).unwrap();
        let vault = d.join("engagement.nsv");
        let receipt = seal(
            &[a.clone(), b.clone()],
            &vault,
            "correct horse",
            &options(Tier::T0),
        )
        .unwrap();
        assert_eq!(receipt.files, 2);
        assert_eq!(receipt.stored, 2);
        assert_eq!(receipt.sha256.len(), 64);
        assert!(
            !std::fs::read(&vault).unwrap().starts_with(b"host"),
            "content must be encrypted"
        );

        let opened = open(&vault, "correct horse").unwrap();
        assert_eq!(opened.header.engagement, "acme-q4");
        assert_eq!(opened.files.len(), 2);
        assert_eq!(opened.files[0].1, std::fs::read(&a).unwrap());
        assert_eq!(opened.files[1].1, std::fs::read(&b).unwrap());

        // The header is readable without the passphrase and carries no content.
        let header = read_header(&vault).unwrap();
        assert_eq!(header.tier, Tier::T0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_wrong_passphrase_is_refused_with_a_plain_message() {
        let d = dir("wrong");
        let a = d.join("a.txt");
        std::fs::write(&a, "x").unwrap();
        let vault = d.join("v.nsv");
        seal(&[a], &vault, "right", &options(Tier::T0)).unwrap();
        let err = open(&vault, "wrong").unwrap_err();
        assert!(
            err.contains("wrong passphrase") || err.contains("integrity"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_modified_body_or_header_is_detected() {
        let d = dir("tamper");
        let a = d.join("a.txt");
        std::fs::write(&a, "abcdef").unwrap();
        let vault = d.join("v.nsv");
        seal(&[a], &vault, "p", &options(Tier::T0)).unwrap();
        let original = std::fs::read(&vault).unwrap();

        // Flip a byte in the body.
        let mut body = original.clone();
        let at = body.len() - 5;
        body[at] ^= 0x01;
        let body_path = d.join("body.nsv");
        std::fs::write(&body_path, &body).unwrap();
        assert!(open(&body_path, "p").is_err(), "a modified chunk must fail");

        // Flip the tier byte: the key wrap is bound to the header, so it fails too.
        let mut header = original.clone();
        header[5] = Tier::T2.code();
        let header_path = d.join("header.nsv");
        std::fs::write(&header_path, &header).unwrap();
        assert!(
            open(&header_path, "p").is_err(),
            "a modified header must fail"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tier_one_redacts_macs_and_refuses_binaries() {
        let d = dir("tier1");
        let text = d.join("hosts.txt");
        std::fs::write(&text, "gw 00:11:22:33:44:55 and 10.0.0.1\n").unwrap();
        let vault = d.join("v.nsv");
        seal(std::slice::from_ref(&text), &vault, "p", &options(Tier::T1)).unwrap();
        let opened = open(&vault, "p").unwrap();
        let stored = String::from_utf8(opened.files[0].1.clone()).unwrap();
        assert!(stored.contains("XX:XX:XX:XX:XX:XX"), "{stored}");
        assert!(!stored.contains("00:11:22:33:44:55"), "{stored}");

        let binary = d.join("capture.pcap");
        std::fs::write(&binary, [0xff, 0x00, 0x7f]).unwrap();
        let err = seal(&[binary], &d.join("v2.nsv"), "p", &options(Tier::T1)).unwrap_err();
        assert!(err.contains("not UTF-8"), "{err}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tiers_two_and_three_store_no_content() {
        let d = dir("tiers");
        let a = d.join("a.txt");
        std::fs::write(&a, "secret host list").unwrap();
        for tier in [Tier::T2, Tier::T3] {
            let vault = d.join(format!("v{}.nsv", tier.id()));
            let receipt = seal(std::slice::from_ref(&a), &vault, "p", &options(tier)).unwrap();
            assert_eq!(receipt.stored, 0);
            let opened = open(&vault, "p").unwrap();
            assert!(opened.files.is_empty(), "tier {tier:?} stores no bytes");
            assert_eq!(opened.manifest.files.len(), 1);
            assert_eq!(opened.manifest.files[0].sha256.len(), 64);
        }
        // Tier 3 drops the name, tier 2 keeps it.
        let t2 = open(&d.join("v2.nsv"), "p").unwrap();
        let t3 = open(&d.join("v3.nsv"), "p").unwrap();
        assert_eq!(t2.manifest.files[0].name, "a.txt");
        assert!(t3.manifest.files[0].name.starts_with("file-"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An engagement directory with a few loose files, plus the container path beside it.
    fn engagement_dir(tag: &str) -> (PathBuf, PathBuf) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ns-close-{tag}-{nanos}"));
        std::fs::create_dir_all(dir.join("reports")).unwrap();
        std::fs::write(dir.join("notes.md"), "engagement notes").unwrap();
        std::fs::write(dir.join("reports/report.html"), "<html>report</html>").unwrap();
        let container = dir.join("engagement.nsvault");
        (dir, container)
    }

    #[test]
    fn closing_seals_every_stray_and_shreds_the_plaintext() {
        let (dir, container) = engagement_dir("seal");
        let report = close(&dir, &container, "phrase", "ACME", Tier::T0, true).unwrap();
        assert_eq!(report.sealed.len(), 2, "{report:?}");
        assert!(report.clean, "{report:?}");
        assert_eq!(report.shredded, 2);
        // The plaintext is gone, the container opens, and both files are inside it.
        assert!(!dir.join("notes.md").exists());
        assert!(!dir.join("reports/report.html").exists());
        let opened = open(&container, "phrase").unwrap();
        assert_eq!(opened.manifest.engagement, "ACME");
        let mut names: Vec<&str> = opened.files.iter().map(|(n, _)| n.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["notes.md", "report.html"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn closing_twice_keeps_one_copy_of_each_file() {
        let (dir, container) = engagement_dir("twice");
        close(&dir, &container, "phrase", "ACME", Tier::T0, true).unwrap();
        // A second file arrives after the first close, and the first is sealed again by hand.
        std::fs::write(dir.join("late.txt"), "late evidence").unwrap();
        let report = close(&dir, &container, "phrase", "ACME", Tier::T0, true).unwrap();
        assert_eq!(report.sealed.len(), 1, "{report:?}");
        assert_eq!(
            report.sealed[0].path.rsplit(['\\', '/']).next(),
            Some("late.txt")
        );
        let opened = open(&container, "phrase").unwrap();
        assert_eq!(opened.files.len(), 3, "{:?}", opened.files);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn closing_keeps_the_plaintext_when_asked_and_a_symlink_is_never_followed() {
        let (dir, container) = engagement_dir("keep");
        // A symlink out of the engagement: it must be reported, not sealed.
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/hostname", dir.join("outside")).unwrap();
        let report = close(&dir, &container, "phrase", "ACME", Tier::T0, false).unwrap();
        assert_eq!(report.sealed.len(), 2, "{report:?}");
        assert_eq!(report.shredded, 0);
        assert!(dir.join("notes.md").exists(), "--keep-plaintext keeps it");
        assert!(
            report.notes.iter().any(|n| n.contains("kept")),
            "{report:?}"
        );
        #[cfg(unix)]
        assert!(
            report
                .left
                .iter()
                .any(|(p, why)| p.ends_with("outside") && why.contains("symlink")),
            "{report:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn closing_an_empty_directory_is_clean_and_sends_nothing() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("ns-close-empty-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let report = close(
            &dir,
            &dir.join("v.nsvault"),
            "phrase",
            "ACME",
            Tier::T0,
            true,
        )
        .unwrap();
        assert!(report.sealed.is_empty());
        assert!(report.clean);
        assert!(
            !dir.join("v.nsvault").exists(),
            "nothing to seal, no container"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shred_overwrites_and_removes_with_a_receipt() {
        let d = dir("shred");
        let a = d.join("a.txt");
        std::fs::write(&a, "x").unwrap();
        let vault = d.join("v.nsv");
        seal(&[a], &vault, "p", &options(Tier::T0)).unwrap();
        let receipt = shred(&vault).unwrap();
        assert!(!vault.exists());
        assert_eq!(receipt.pre_sha256.len(), 64);
        assert_eq!(receipt.overwrite_sha256.len(), 64);
        assert_ne!(receipt.pre_sha256, receipt.overwrite_sha256);
        assert!(receipt.note.contains("key destruction"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_file_that_is_not_a_vault_is_named_as_such() {
        let d = dir("notvault");
        let f = d.join("x.bin");
        std::fs::write(&f, vec![0x41u8; 200]).unwrap();
        assert!(open(&f, "p").unwrap_err().contains("bad magic"));
        assert!(read_header(&f).unwrap_err().contains("bad magic"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn mac_redaction_leaves_other_hex_alone() {
        assert_eq!(
            redact_macs("a 00:11:22:33:44:55 b"),
            "a XX:XX:XX:XX:XX:XX b"
        );
        assert_eq!(redact_macs("aa-bb-cc-dd-ee-ff"), "XX:XX:XX:XX:XX:XX");
        // A run longer than a MAC is not a MAC.
        assert_eq!(redact_macs("0011223344556677"), "0011223344556677");
        assert_eq!(redact_macs("10.0.0.1"), "10.0.0.1");
    }

    #[test]
    fn the_tier_ids_round_trip() {
        for t in Tier::ALL {
            assert_eq!(Tier::parse(t.id()), Some(t));
        }
        assert_eq!(Tier::parse("4"), None);
    }
    #[test]
    fn a_rotation_changes_the_passphrase_and_keeps_the_content() {
        let dir = std::env::temp_dir().join(format!("ns-rotate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engagement.nsvault");
        let source = dir.join("notes.txt");
        std::fs::write(&source, "engagement notes").unwrap();
        let options = SealOptions {
            tier: Tier::T0,
            engagement: "ACME".into(),
            expires: None,
        };
        seal(std::slice::from_ref(&source), &path, "old pass", &options).unwrap();
        let rotation = rotate(&path, "old pass", "new pass").unwrap();
        assert_eq!(rotation.files, 1);
        assert_ne!(rotation.digest, rotation.previous);
        // The old passphrase no longer opens it, the new one does, and the content survived.
        assert!(open(&path, "old pass").is_err());
        let opened = open(&path, "new pass").unwrap();
        assert_eq!(opened.manifest.engagement, "ACME");
        assert_eq!(opened.files.len(), 1);
        assert_eq!(opened.files[0].1, b"engagement notes");
        // No leftovers from the swap.
        assert!(!dir.join("engagement.nsvault.new").exists());
        assert!(!dir.join("engagement.nsvault.replaced").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rotation_that_cannot_open_the_old_container_leaves_it_alone() {
        let dir = std::env::temp_dir().join(format!("ns-rotate-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engagement.nsvault");
        let source = dir.join("notes.txt");
        std::fs::write(&source, "notes").unwrap();
        let options = SealOptions {
            tier: Tier::T0,
            engagement: "ACME".into(),
            expires: None,
        };
        seal(&[source], &path, "correct", &options).unwrap();
        let err = rotate(&path, "wrong", "new").unwrap_err();
        assert!(err.contains("passphrase") || err.contains("key"), "{err}");
        // The original is untouched and still opens with its passphrase.
        let opened = open(&path, "correct").unwrap();
        assert_eq!(opened.files.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotating_to_the_same_or_an_empty_passphrase_is_refused() {
        let dir = std::env::temp_dir().join(format!("ns-rotate-same-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engagement.nsvault");
        let source = dir.join("notes.txt");
        std::fs::write(&source, "notes").unwrap();
        let options = SealOptions {
            tier: Tier::T0,
            engagement: "ACME".into(),
            expires: None,
        };
        seal(&[source], &path, "same", &options).unwrap();
        assert!(
            rotate(&path, "same", "same")
                .unwrap_err()
                .contains("nothing")
        );
        assert!(rotate(&path, "same", "").unwrap_err().contains("empty"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
