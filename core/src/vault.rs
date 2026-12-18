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
    io::{ErrorKind, Read, Write},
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
/// Extra room inside the sealed payload for the manifest itself.
const MANIFEST_ALLOWANCE: usize = 16 << 20;
/// The largest container this host will read, checked from the file metadata before the file is
/// loaded: the payload cap plus the manifest allowance and per-chunk framing (length word and
/// Poly1305 tag).
pub const MAX_CONTAINER_BYTES: u64 = (MAX_PAYLOAD
    + MANIFEST_ALLOWANCE
    + PREAMBLE
    + ((MAX_PAYLOAD + MANIFEST_ALLOWANCE) / CHUNK + 2) * (4 + 16))
    as u64;
/// PBKDF2 iterations. Deliberately high enough to be a real cost on a laptop and low enough that a
/// 40 MB engagement still seals in about a second.
pub const ITERATIONS: u32 = 400_000;
/// The most PBKDF2 iterations a container header may ask for. The header is not authenticated
/// before the key is derived, so without a ceiling a hostile file could make `open` spend hours of
/// CPU before it is rejected; ten million is twenty-five times the current default and still a
/// bounded, deliberate cost.
pub const MAX_ITERATIONS: u32 = 10_000_000;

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
    /// SHA-256 of the bytes **as stored** (after the tier projection). At tier 1 this is the hash
    /// of the redacted text, not of the plaintext, which is what verification after a close has to
    /// compare against. Absent in containers written before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_sha256: Option<String>,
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
    /// The stored files, in manifest order and paired **by position** (duplicate names are not
    /// collapsed); empty for tiers 2 and 3.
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
    hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(64);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// SHA-256 of a whole file, streamed so `read_header` does not have to hold it in memory.
fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut reader = std::io::BufReader::new(file);
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = [0u8; 64 << 10];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if read == 0 {
            break;
        }
        context.update(&buffer[..read]);
    }
    Ok(hex(context.finish().as_ref()))
}

/// Refuses a name a container may not carry. The manifest arrives inside the authenticated body,
/// but it is still input from whichever program wrote the container: a name with `..`, a root, a
/// drive prefix or a control character must never reach a path join.
pub fn safe_entry_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("the name is empty".into());
    }
    if name.len() > 4096 {
        return Err("the name is longer than 4096 bytes".into());
    }
    let bytes = name.as_bytes();
    if bytes[0] == b'/' {
        return Err("the name is an absolute path".into());
    }
    if bytes.len() > 1 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err("the name starts with a Windows drive prefix".into());
    }
    if name.contains('\\') {
        return Err("the name contains a backslash; only '/' separates path components".into());
    }
    for c in name.chars() {
        if c.is_control() {
            return Err(format!(
                "the name contains the control character U+{:04X}",
                c as u32
            ));
        }
    }
    for component in name.split('/') {
        if component.is_empty() {
            return Err("the name has an empty path component".into());
        }
        if component == "." || component == ".." {
            return Err(format!(
                "the name contains the path component {component:?}"
            ));
        }
        // Windows resolves these in every directory, to a device rather than to a file.
        let stem = component
            .split('.')
            .next()
            .unwrap_or(component)
            .trim_end()
            .to_ascii_uppercase();
        let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || stem
                .strip_prefix("COM")
                .or_else(|| stem.strip_prefix("LPT"))
                .is_some_and(|n| n.len() == 1 && matches!(n.as_bytes()[0], b'1'..=b'9'));
        if reserved {
            return Err(format!(
                "the name component {component:?} is a Windows device name"
            ));
        }
        if component.ends_with('.') || component.ends_with(' ') {
            return Err("a name component ends with a dot or a space".into());
        }
    }
    Ok(())
}

fn validate_manifest_names(manifest: &Manifest) -> Result<(), String> {
    for entry in &manifest.files {
        safe_entry_name(&entry.name).map_err(|why| {
            format!(
                "the container lists the unsafe file entry {:?}: {why}",
                entry.name
            )
        })?;
    }
    Ok(())
}

/// The bytes a container actually stores for `bytes` at `tier`.
fn stored_body(tier: Tier, name: &str, bytes: &[u8]) -> Result<Vec<u8>, String> {
    if !tier.stores_content() {
        return Ok(Vec::new());
    }
    match tier {
        Tier::T0 => Ok(bytes.to_vec()),
        Tier::T1 => {
            let text = std::str::from_utf8(bytes).map_err(|_| {
                format!(
                    "{name} is not UTF-8 text, so tier 1 cannot redact it; seal it at tier 0 \
                     deliberately or export it at tier 2"
                )
            })?;
            Ok(redact_macs(text).into_bytes())
        }
        Tier::T2 | Tier::T3 => Ok(Vec::new()),
    }
}

/// Gives a file the mode a vault is meant to have: 0600 on Unix (the operator, nobody else), and a
/// no-op on platforms whose file permissions are not modelled here.
pub fn private_file(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Creates `path` and any missing parent, giving every directory it creates 0700 on Unix. An
/// existing component (including a symlink) is left alone; the caller decides whether it is
/// inside the directory it means to write into.
pub fn private_dir_all(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    let mut missing = vec![];
    let mut at = path.to_path_buf();
    loop {
        match std::fs::symlink_metadata(&at) {
            Ok(_) => break,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                missing.push(at.clone());
                match at.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => at = parent.to_path_buf(),
                    _ => break,
                }
            }
            Err(e) => return Err(format!("{}: {e}", at.display())),
        }
    }
    for dir in missing.iter().rev() {
        match std::fs::create_dir(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("{}: {e}", dir.display()))?;
        }
    }
    Ok(())
}

/// The sibling path a container is written to before it is renamed into place.
fn temp_beside(out: &Path) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut name = out
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "container".into());
    name.push(format!(".tmp-{}-{nanos}", std::process::id()));
    out.with_file_name(name)
}

/// Removes a stale file at `path`, but never through a symlink: a link (even a dangling one) at a
/// temp or rotation path is an attack, not a leftover.
fn clear_stale(path: &Path, what: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "{} is a symlink; refusing to use it as {what}",
            path.display()
        )),
        Ok(meta) if meta.is_file() => {
            std::fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))
        }
        Ok(_) => Err(format!(
            "{} exists and is not a regular file; refusing to use it as {what}",
            path.display()
        )),
    }
}

/// Writes a container to a sibling temp file, syncs it and renames it into place. The temp file is
/// created with `create_new` and 0600, so an existing symlink cannot be followed and a second
/// writer cannot share it; the destination guard refuses to replace anything unless asked.
fn write_container(out: &Path, bytes: &[u8], overwrite: bool) -> Result<(), String> {
    match std::fs::symlink_metadata(out) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "{} is a symlink; refusing to write through it",
                out.display()
            ));
        }
        Ok(meta) if !overwrite => {
            return Err(format!(
                "{} already exists ({} bytes); refusing to replace a container (remove it, or use \
                 a command that verifies the replacement first)",
                out.display(),
                meta.len()
            ));
        }
        Ok(meta) if meta.is_dir() => {
            return Err(format!("{} is a directory", out.display()));
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", out.display())),
    }
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        private_dir_all(parent)?;
    }
    let temp = temp_beside(out);
    let written = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        private_file(&temp).map_err(std::io::Error::other)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        match std::fs::rename(&temp, out) {
            Ok(()) => Ok(()),
            Err(first) if overwrite => {
                // Windows cannot always replace an existing file with rename; retry once without
                // it. The destination was checked above, so this does not follow a symlink.
                match std::fs::remove_file(out) {
                    Ok(()) => std::fs::rename(&temp, out),
                    Err(_) => Err(first),
                }
            }
            Err(e) => Err(e),
        }
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written.map_err(|e| format!("{}: {e}", out.display()))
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

/// Seals `files` into `out`. Every file gets a unique name inside the container, so sealing two
/// paths with the same basename does not silently lose one of them.
pub fn seal(
    files: &[PathBuf],
    out: &Path,
    passphrase: &str,
    options: &SealOptions,
) -> Result<Receipt, String> {
    let mut named: Vec<(String, Vec<u8>)> = vec![];
    let mut taken = std::collections::BTreeSet::new();
    for (index, path) in files.iter().enumerate() {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let base = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("file-{index}"));
        named.push((unique_name(&base, &mut taken), bytes));
    }
    seal_memory(&named, out, passphrase, options)
}

/// A name that is not already in `taken`: `notes.txt`, then `notes-2.txt`, `notes-3.txt`, ...
fn unique_name(base: &str, taken: &mut std::collections::BTreeSet<String>) -> String {
    if taken.insert(base.to_string()) {
        return base.to_string();
    }
    let (stem, extension) = match base.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
            (stem.to_string(), Some(ext.to_string()))
        }
        _ => (base.to_string(), None),
    };
    for number in 2u32.. {
        let candidate = match &extension {
            Some(ext) => format!("{stem}-{number}.{ext}"),
            None => format!("{stem}-{number}"),
        };
        if taken.insert(candidate.clone()) {
            return candidate;
        }
    }
    unreachable!("the counter is unbounded")
}

/// Seals in-memory entries into `out`: the path for content that must never touch the disk
/// unencrypted (a captured credential blob, for instance).
///
/// An existing destination is refused: sealing over a container is how an engagement is lost, and
/// the caller has to be the one who says it means to replace it (`close` and `rotate` do, after
/// verifying the replacement).
pub fn seal_memory(
    named: &[(String, Vec<u8>)],
    out: &Path,
    passphrase: &str,
    options: &SealOptions,
) -> Result<Receipt, String> {
    seal_memory_with(named, out, passphrase, options, false)
}

/// [`seal_memory`] with the destination policy explicit. `overwrite = false` refuses an existing
/// container; `true` is only used for a temp path the caller has already verified.
fn seal_memory_with(
    named: &[(String, Vec<u8>)],
    out: &Path,
    passphrase: &str,
    options: &SealOptions,
    overwrite: bool,
) -> Result<Receipt, String> {
    if passphrase.is_empty() {
        return Err("The passphrase must not be empty".into());
    }
    // Work out the manifest and the plaintext bodies, applying the tier.
    let mut entries = vec![];
    let mut bodies: Vec<Vec<u8>> = vec![];
    for (index, (name, bytes)) in named.iter().enumerate() {
        let name = if options.tier.keeps_names() {
            name.clone()
        } else {
            format!("file-{index}")
        };
        safe_entry_name(&name)
            .map_err(|why| format!("the file name {name:?} cannot go into a container: {why}"))?;
        let stored = stored_body(options.tier, &name, bytes)?;
        entries.push(FileEntry {
            name,
            size: bytes.len() as u64,
            sha256: sha256_hex(bytes),
            stored: options.tier.stores_content(),
            stored_sha256: options.tier.stores_content().then(|| sha256_hex(&stored)),
        });
        bodies.push(stored);
    }
    let manifest = Manifest {
        engagement: options.engagement.clone(),
        tier: options.tier,
        created: now(),
        expires: options.expires,
        files: entries,
    };
    seal_prepared(&manifest, &bodies, out, passphrase, overwrite)
}

/// Seals a manifest whose entries and stored bodies are already decided: the path `close` and
/// `rotate` use so that the original SHA-256 of every file (not the hash of a redacted tier-1
/// body) and the order of duplicate names survive a re-seal.
fn seal_prepared(
    manifest: &Manifest,
    bodies: &[Vec<u8>],
    out: &Path,
    passphrase: &str,
    overwrite: bool,
) -> Result<Receipt, String> {
    if passphrase.is_empty() {
        return Err("The passphrase must not be empty".into());
    }
    if bodies.len() != manifest.files.len() {
        return Err("the manifest and the stored bodies do not line up".into());
    }
    let iterations = ITERATIONS;
    let salt: [u8; 16] = random()?;
    let mut total = 0usize;
    for (entry, body) in manifest.files.iter().zip(bodies) {
        if entry.stored {
            total = total.saturating_add(body.len());
        }
    }
    if total > MAX_PAYLOAD {
        return Err(format!(
            "the engagement is larger than {} MiB; seal fewer files per container",
            MAX_PAYLOAD >> 20
        ));
    }
    let manifest_json = serde_json::to_vec(manifest)
        .map_err(|e| format!("the manifest could not be built: {e}"))?;
    if manifest_json.len() > MANIFEST_ALLOWANCE {
        return Err(format!(
            "the manifest is larger than the {MANIFEST_ALLOWANCE} bytes this format allows"
        ));
    }
    // The plaintext body of the container: manifest length, manifest, then every stored body.
    let mut plain = Vec::with_capacity(total + manifest_json.len() + 12);
    plain.extend_from_slice(b"NSVAULT1");
    plain.extend_from_slice(&(manifest_json.len() as u32).to_le_bytes());
    plain.extend_from_slice(&manifest_json);
    for (entry, body) in manifest.files.iter().zip(bodies) {
        if entry.stored {
            plain.extend_from_slice(body);
        }
    }

    // Header, then the sealed data key.
    let header = Header {
        engagement: manifest.engagement.clone(),
        tier: manifest.tier,
        created: manifest.created,
        expires: manifest.expires,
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
                    manifest.tier,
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
    write_container(out, &out_bytes, overwrite)?;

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

/// The header fields that can be read before the key is derived.
struct Preamble {
    tier: Tier,
    created: i64,
    expires_raw: i64,
    iterations: u32,
    salt: [u8; 16],
    wrap_nonce: [u8; 12],
}

/// Refuses a file from its metadata, before a single content byte is loaded.
fn check_container_len(len: u64, max: u64) -> Result<(), String> {
    if len < PREAMBLE as u64 {
        return Err("the file is too short to be a Network Scope vault".into());
    }
    if len > max {
        return Err(format!(
            "the container is {len} bytes, more than the {max} this host will read; refusing it"
        ));
    }
    Ok(())
}

/// Validates the unauthenticated preamble, including the PBKDF2 cost it asks for, so nothing
/// expensive happens on the word of a hostile header.
fn parse_preamble(preamble: &[u8]) -> Result<Preamble, String> {
    if preamble.len() < PREAMBLE {
        return Err("the file is too short to be a Network Scope vault".into());
    }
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
    if iterations == 0 {
        return Err(
            "the vault header asks for zero PBKDF2 iterations, which cannot derive a key".into(),
        );
    }
    if iterations > MAX_ITERATIONS {
        return Err(format!(
            "the vault header asks for {iterations} PBKDF2 iterations, more than the \
             {MAX_ITERATIONS} this host will spend; refusing it before deriving a key"
        ));
    }
    let salt: [u8; 16] = preamble[44..60]
        .try_into()
        .map_err(|_| "the vault header is truncated".to_string())?;
    let wrap_nonce: [u8; 12] = preamble[60..72]
        .try_into()
        .map_err(|_| "the vault header is truncated".to_string())?;
    Ok(Preamble {
        tier,
        created,
        expires_raw,
        iterations,
        salt,
        wrap_nonce,
    })
}

/// Reads the header of a container without the passphrase.
pub fn read_header(path: &Path) -> Result<Header, String> {
    let metadata = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    check_container_len(metadata.len(), MAX_CONTAINER_BYTES)?;
    let mut file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut preamble = [0u8; PREAMBLE];
    file.read_exact(&mut preamble)
        .map_err(|_| "the file is too short to be a Network Scope vault".to_string())?;
    let parsed = parse_preamble(&preamble)?;
    let digest = sha256_file_hex(path)?;
    Ok(Header {
        engagement: String::new(),
        tier: parsed.tier,
        created: parsed.created,
        expires: (parsed.expires_raw != 0).then_some(parsed.expires_raw),
        iterations: parsed.iterations,
        digest: digest[..16].to_string(),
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

/// Splits the decrypted payload into its manifest and the stored bodies. The check is `< 12`, not
/// `< 8`: the manifest length lives in bytes 8..12, so an eight-byte payload used to panic here.
fn parse_payload(plain: &[u8]) -> Result<(Manifest, &[u8]), String> {
    if plain.len() < 12 || &plain[..8] != b"NSVAULT1" {
        return Err("the sealed payload is not a Network Scope manifest".into());
    }
    let manifest_len = u32::from_le_bytes([plain[8], plain[9], plain[10], plain[11]]) as usize;
    let end = 12usize
        .checked_add(manifest_len)
        .ok_or("the manifest length overflows")?;
    let manifest_bytes = plain.get(12..end).ok_or("the manifest is truncated")?;
    let manifest: Manifest = serde_json::from_slice(manifest_bytes)
        .map_err(|e| format!("the manifest could not be read: {e}"))?;
    Ok((manifest, &plain[end..]))
}

/// Opens a container. The passphrase is the only secret.
pub fn open(path: &Path, passphrase: &str) -> Result<Opened, String> {
    open_limited(path, passphrase, MAX_CONTAINER_BYTES)
}

/// [`open`] with an explicit size cap, so the oversize refusal can be tested without a huge file.
fn open_limited(path: &Path, passphrase: &str, max_bytes: u64) -> Result<Opened, String> {
    let metadata = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    check_container_len(metadata.len(), max_bytes)?;
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // `take` bounds the allocation even if the file grows between the check and the read.
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // The file may have grown between the metadata check and the read; check what was loaded too.
    check_container_len(bytes.len() as u64, max_bytes)?;
    if bytes.len() < PREAMBLE {
        return Err("the file is too short to be a Network Scope vault".into());
    }
    let parsed = parse_preamble(&bytes[..PREAMBLE])?;
    let tier = parsed.tier;
    let header_slice = &bytes[..HEADER_LEN];
    let wrapped = &bytes[72..PREAMBLE];

    let kek = derive_kek(passphrase, &parsed.salt, parsed.iterations)?;
    let kek_key = aead_key(&kek)?;
    let mut dek = wrapped.to_vec();
    let dek_plain = kek_key
        .open_in_place(
            aead::Nonce::assume_unique_for_key(parsed.wrap_nonce),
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
    let (manifest, mut rest) = parse_payload(&plain)?;
    if manifest.tier != tier {
        return Err(
            "the vault header and its manifest disagree about the tier: the vault was modified"
                .into(),
        );
    }
    validate_manifest_names(&manifest)?;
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
        created: parsed.created,
        expires: (parsed.expires_raw != 0).then_some(parsed.expires_raw),
        iterations: parsed.iterations,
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
        || name.contains(".tmp-")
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
    let (found, mut left) = strays(dir, container)?;
    let mut notes = vec![
        "shredding overwrites the file once and removes it: it proves key destruction, not bit \
         destruction (SSD wear-levelling, snapshots and backups can retain ciphertext)"
            .to_string(),
    ];
    let container_exists = match std::fs::symlink_metadata(container) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "{} is a symlink; refusing to close an engagement through it",
                container.display()
            ));
        }
        Ok(_) => true,
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(format!("{}: {e}", container.display())),
    };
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
    let (mut entries, mut bodies, header_tier, expires, name, created) = if container_exists {
        let opened = open(container, passphrase)?;
        let (entries, bodies) = pair_manifest_bodies(&opened)?;
        (
            entries,
            bodies,
            opened.manifest.tier,
            opened.manifest.expires,
            opened.manifest.engagement,
            opened.manifest.created,
        )
    } else {
        (vec![], vec![], tier, None, engagement.to_string(), now())
    };
    if !header_tier.stores_content() {
        return Err(format!(
            "the container is tier {}, which does not store file content: nothing can be sealed into it",
            header_tier.id()
        ));
    }
    // The original hash of every entry, so a second close recognises a tier-1 file whose stored
    // body is the redacted text rather than the plaintext.
    let mut existing: std::collections::BTreeMap<String, String> = entries
        .iter()
        .map(|entry| (entry.name.clone(), entry.sha256.clone()))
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
        safe_entry_name(&name).map_err(|why| {
            format!(
                "{}: the file name {name:?} cannot go into a container: {why}",
                stray.path
            )
        })?;
        let stored = stored_body(header_tier, &name, &bytes)?;
        entries.push(FileEntry {
            name: name.clone(),
            size: bytes.len() as u64,
            sha256: stray.sha256.clone(),
            stored: true,
            stored_sha256: Some(sha256_hex(&stored)),
        });
        bodies.push(stored);
        existing.insert(name, stray.sha256.clone());
        sealed.push(stray.clone());
    }
    if sealed.is_empty() {
        // Everything was already inside; only the shredding is left.
        let mut shredded = 0;
        if shred {
            shredded = shred_strays(&found, &mut left);
        } else {
            notes.push("the plaintext files were kept (--keep-plaintext)".to_string());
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
    clear_stale(&beside, "the temporary container")?;
    let manifest = Manifest {
        engagement: name.clone(),
        tier: header_tier,
        created,
        expires,
        files: entries,
    };
    // `seal_prepared` keeps every entry's original SHA-256 and the position of duplicate names.
    let receipt = seal_prepared(&manifest, &bodies, &beside, passphrase, true)?;
    let verified = open(&beside, passphrase).map_err(|e| {
        let _ = std::fs::remove_file(&beside);
        format!("the new container did not open: {e}")
    })?;
    // Verification compares against what the container was meant to *store*: the tier projection's
    // hash, not the plaintext hash (which tier 1 deliberately changes), and in order rather than by
    // name, so duplicate names cannot mask a missing body.
    let expected: Vec<String> = manifest
        .files
        .iter()
        .zip(&bodies)
        .filter(|(entry, _)| entry.stored)
        .map(|(_, body)| sha256_hex(body))
        .collect();
    let actual: Vec<String> = verified
        .files
        .iter()
        .map(|(_, body)| sha256_hex(body))
        .collect();
    let expected_names: Vec<&str> = manifest
        .files
        .iter()
        .filter(|entry| entry.stored)
        .map(|entry| entry.name.as_str())
        .collect();
    let actual_names: Vec<&str> = verified
        .manifest
        .files
        .iter()
        .filter(|entry| entry.stored)
        .map(|entry| entry.name.as_str())
        .collect();
    if expected != actual || expected_names != actual_names {
        let _ = std::fs::remove_file(&beside);
        return Err(
            "the new container does not hold the files that were sealed into it; the old container \
             was left untouched"
                .into(),
        );
    }
    // Swap: the old container (when there was one) is replaced only now.
    if let Err(e) = std::fs::rename(&beside, container) {
        let _ = std::fs::remove_file(&beside);
        return Err(format!("{}: {e}", container.display()));
    }
    notes.push(format!(
        "the new container verified ({} bytes) before it replaced the old one",
        receipt.header.bytes
    ));
    let mut shredded = 0;
    if shred {
        // Only after the container verified: a plaintext file that changed since it was read is
        // left alone (and reported) rather than shredded as if its content were inside.
        shredded = shred_strays(&found, &mut left);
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

/// Pairs a container's manifest entries with their stored bodies **by position**, so two entries
/// with the same name keep their own bodies instead of the first match winning.
fn pair_manifest_bodies(opened: &Opened) -> Result<(Vec<FileEntry>, Vec<Vec<u8>>), String> {
    let mut entries = Vec::with_capacity(opened.manifest.files.len());
    let mut bodies = Vec::with_capacity(opened.manifest.files.len());
    let mut stored = opened.files.iter();
    for entry in &opened.manifest.files {
        if entry.stored {
            let Some((name, body)) = stored.next() else {
                return Err(
                    "the container's manifest lists content that is not in the container".into(),
                );
            };
            if name != &entry.name {
                return Err("the container's manifest and its stored files do not line up".into());
            }
            bodies.push(body.clone());
        } else {
            bodies.push(Vec::new());
        }
        entries.push(entry.clone());
    }
    if stored.next().is_some() {
        return Err("the container holds content its manifest does not list".into());
    }
    Ok((entries, bodies))
}

/// Shreds the plaintext that was just sealed, one file at a time, refusing anything that is not
/// safe to destroy: a hard link (another name for the same inode), a file that changed since it
/// was read, or a file that cannot be read again. Every refusal becomes a `left` entry with its
/// reason; nothing is shredded that was not verified first.
fn shred_strays(found: &[Stray], left: &mut LeftAlone) -> usize {
    let mut shredded = 0;
    for stray in found {
        let path = Path::new(&stray.path);
        if let Some(reason) = hard_link_reason(path) {
            left.push((stray.path.clone(), reason));
            continue;
        }
        match std::fs::read(path) {
            Ok(bytes) if sha256_hex(&bytes) == stray.sha256 => {}
            Ok(_) => {
                left.push((
                    stray.path.clone(),
                    "changed after it was sealed: not shredded".into(),
                ));
                continue;
            }
            Err(e) => {
                left.push((
                    stray.path.clone(),
                    format!("could not be read again ({e}): not shredded"),
                ));
                continue;
            }
        }
        match shred_file(path) {
            Ok(()) => shredded += 1,
            Err(e) => left.push((stray.path.clone(), format!("not shredded: {e}"))),
        }
    }
    shredded
}

/// Why `path` must not be shredded: on Unix a second hard link means the inode is also named
/// somewhere else, and overwriting it would destroy that other name too.
fn hard_link_reason(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata(path)
            && meta.nlink() > 1
        {
            return Some(format!(
                "a hard link ({} names for the same file): shredding it would destroy the other names",
                meta.nlink()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    None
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
    // Pair by position, not by name: two entries with the same name are two files, and `.find()`
    // would give the second one the first one's body.
    let (_, bodies) = pair_manifest_bodies(&opened)?;
    let temporary = path.with_extension("nsvault.new");
    clear_stale(&temporary, "the rotated container")?;
    let receipt = seal_prepared(&opened.manifest, &bodies, &temporary, new_passphrase, true)?;
    // The new container must open with its own passphrase before anything is replaced.
    verify(&temporary, new_passphrase).map_err(|e| {
        let _ = std::fs::remove_file(&temporary);
        format!("the rotated container did not verify ({e}); the old one is untouched")
    })?;
    let previous = path.with_extension("nsvault.replaced");
    clear_stale(&previous, "the previous container")?;
    std::fs::rename(path, &previous).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Err(e) = std::fs::rename(&temporary, path) {
        // Put the old container back: a failed rotation must not lose the engagement.
        let _ = std::fs::rename(&previous, path);
        let _ = std::fs::remove_file(&temporary);
        return Err(format!("the new container could not be put in place: {e}"));
    }
    std::fs::remove_file(&previous).ok();
    Ok(Rotation {
        files: opened.manifest.files.len(),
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
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "{} is a symlink; refusing to shred through it",
                path.display()
            ));
        }
        Ok(_) => {}
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    if let Some(reason) = hard_link_reason(path) {
        return Err(format!(
            "{}: {reason}; refusing to shred it",
            path.display()
        ));
    }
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

    fn manifest_with(name: &str, body: &[u8]) -> Manifest {
        Manifest {
            engagement: "evil".into(),
            tier: Tier::T0,
            created: 1,
            expires: None,
            files: vec![FileEntry {
                name: name.into(),
                size: body.len() as u64,
                sha256: sha256_hex(body),
                stored: true,
                stored_sha256: Some(sha256_hex(body)),
            }],
        }
    }

    /// Writes a container whose manifest the caller chose, bypassing the name checks that
    /// `seal_memory` applies: what a hostile container looks like after it decrypts.
    fn crafted(d: &Path, manifest: &Manifest, bodies: &[Vec<u8>]) -> PathBuf {
        let out = d.join("crafted.nsv");
        seal_prepared(manifest, bodies, &out, "phrase", false).unwrap();
        out
    }

    #[test]
    fn a_manifest_name_cannot_escape_the_output_directory() {
        let d = dir("escape");
        let container = crafted(
            &d,
            &manifest_with("../escape.txt", b"pwned"),
            &[b"pwned".to_vec()],
        );
        let err = open(&container, "phrase").unwrap_err();
        assert!(err.contains("../escape.txt"), "{err}");
        assert!(err.contains("unsafe file entry"), "{err}");
        assert!(
            !d.join("escape.txt").exists(),
            "no file may appear outside the container's directory"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn absolute_and_control_character_names_are_refused() {
        let d = dir("absolute-name");
        for (index, name) in [
            "/tmp/escape.txt",
            "C:/Windows/escape.txt",
            "C:\\Windows\\escape.txt",
            "\\\\server\\share\\escape.txt",
            "a//b",
            "./escape.txt",
            "..",
            "",
            "nul\u{0}byte",
            "control\u{1}character",
            "CON",
        ]
        .into_iter()
        .enumerate()
        {
            let out = d.join(format!("crafted-{index}.nsv"));
            seal_prepared(
                &manifest_with(name, b"x"),
                &[b"x".to_vec()],
                &out,
                "phrase",
                false,
            )
            .unwrap();
            let err = open(&out, "phrase").unwrap_err();
            assert!(err.contains("unsafe file entry"), "{name:?}: {err}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_nested_relative_name_is_accepted() {
        assert!(safe_entry_name("reports/report.html").is_ok());
        assert!(safe_entry_name("a.txt").is_ok());
        assert!(safe_entry_name("a b/c-d_e.txt").is_ok());
    }

    #[test]
    fn a_hostile_iteration_count_is_refused_before_deriving() {
        let d = dir("iterations");
        let a = d.join("a.txt");
        std::fs::write(&a, "x").unwrap();
        let vault = d.join("v.nsv");
        seal(&[a], &vault, "p", &options(Tier::T0)).unwrap();
        let original = std::fs::read(&vault).unwrap();
        for (label, value) in [("zero", 0u32), ("huge", u32::MAX)] {
            let mut bytes = original.clone();
            bytes[40..44].copy_from_slice(&value.to_le_bytes());
            let path = d.join(format!("{label}.nsv"));
            std::fs::write(&path, &bytes).unwrap();
            let err = open(&path, "p").unwrap_err();
            assert!(err.contains("iterations"), "{label}: {err}");
            let err = read_header(&path).unwrap_err();
            assert!(err.contains("iterations"), "{label}: {err}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_oversized_container_is_refused_before_it_is_read() {
        let d = dir("oversized");
        let a = d.join("a.txt");
        std::fs::write(&a, "x").unwrap();
        let vault = d.join("v.nsv");
        seal(&[a], &vault, "p", &options(Tier::T0)).unwrap();
        // The cap is checked before the read; a tiny cap proves the refusal path.
        let err = open_limited(&vault, "p", 32).unwrap_err();
        assert!(err.contains("more than"), "{err}");
        // A file whose *metadata* is over the real cap is refused without being loaded.
        let big = d.join("big.nsv");
        let file = std::fs::File::create(&big).unwrap();
        file.set_len(MAX_CONTAINER_BYTES + 1).unwrap();
        drop(file);
        assert!(
            read_header(&big).unwrap_err().contains("more than"),
            "read_header must refuse on metadata"
        );
        assert!(
            open(&big, "p").unwrap_err().contains("more than"),
            "open must refuse on metadata"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn sealing_refuses_to_replace_an_existing_container() {
        let d = dir("overwrite");
        let a = d.join("a.txt");
        std::fs::write(&a, "first").unwrap();
        let vault = d.join("v.nsv");
        seal(std::slice::from_ref(&a), &vault, "p", &options(Tier::T0)).unwrap();
        let before = std::fs::read(&vault).unwrap();
        std::fs::write(&a, "second").unwrap();
        let err = seal(&[a], &vault, "p", &options(Tier::T0)).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        assert!(err.contains("v.nsv"), "{err}");
        assert_eq!(
            std::fs::read(&vault).unwrap(),
            before,
            "the old container is untouched"
        );
        // The overwrite path `close`/`rotate` use can replace it, atomically and without leftovers.
        let entries = vec![("b.txt".to_string(), b"third".to_vec())];
        seal_memory_with(&entries, &vault, "p", &options(Tier::T0), true).unwrap();
        assert_eq!(open(&vault, "p").unwrap().files[0].1, b"third");
        let leftovers: Vec<String> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn closing_at_tier_one_verifies_the_stored_body() {
        let (dir, container) = engagement_dir("tier1-close");
        std::fs::write(dir.join("notes.md"), "gw 00:11:22:33:44:55\n").unwrap();
        let original = std::fs::read(dir.join("notes.md")).unwrap();
        let report = close(&dir, &container, "phrase", "ACME", Tier::T1, true).unwrap();
        assert_eq!(report.shredded, 2, "{report:?}");
        assert!(report.clean, "{report:?}");
        assert!(!dir.join("notes.md").exists(), "the plaintext is shredded");
        let opened = open(&container, "phrase").unwrap();
        let stored = opened
            .files
            .iter()
            .find(|(name, _)| name == "notes.md")
            .unwrap();
        assert_eq!(stored.1, b"gw XX:XX:XX:XX:XX:XX\n");
        let entry = opened
            .manifest
            .files
            .iter()
            .find(|entry| entry.name == "notes.md")
            .unwrap();
        // The manifest keeps the plaintext hash; verification compared the stored body's hash.
        assert_eq!(entry.sha256, sha256_hex(&original));
        assert_eq!(entry.stored_sha256, Some(sha256_hex(&stored.1)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn closing_at_tier_one_recognises_a_file_that_is_already_inside() {
        let (dir, container) = engagement_dir("tier1-twice");
        std::fs::write(dir.join("notes.md"), "gw 00:11:22:33:44:55\n").unwrap();
        close(&dir, &container, "phrase", "ACME", Tier::T1, false).unwrap();
        let report = close(&dir, &container, "phrase", "ACME", Tier::T1, false).unwrap();
        assert!(report.sealed.is_empty(), "{report:?}");
        assert!(
            report.already_sealed.iter().any(|n| n == "notes.md"),
            "{report:?}"
        );
        let opened = open(&container, "phrase").unwrap();
        assert_eq!(
            opened.manifest.files.len(),
            2,
            "{:?}",
            opened.manifest.files
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_tier_one_close_leaves_the_plaintext_alone() {
        let (dir, container) = engagement_dir("tier1-refused");
        std::fs::write(dir.join("capture.pcap"), [0xff, 0x00, 0x7f]).unwrap();
        let err = close(&dir, &container, "phrase", "ACME", Tier::T1, true).unwrap_err();
        assert!(err.contains("not UTF-8"), "{err}");
        assert!(dir.join("notes.md").exists(), "nothing is shredded");
        assert!(dir.join("capture.pcap").exists());
        assert!(!container.exists(), "no container is left behind");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_that_changed_after_it_was_sealed_is_not_shredded() {
        let d = dir("changed-before-shred");
        let file = d.join("notes.txt");
        std::fs::write(&file, "original").unwrap();
        let stale = Stray {
            path: file.display().to_string(),
            bytes: 8,
            sha256: sha256_hex(b"original"),
        };
        std::fs::write(&file, "changed").unwrap();
        let mut left: LeftAlone = vec![];
        assert_eq!(shred_strays(&[stale], &mut left), 0);
        assert!(file.exists(), "a changed file is never shredded");
        assert!(
            left.iter()
                .any(|(_, why)| why.contains("changed after it was sealed")),
            "{left:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_at_the_close_temp_path_is_never_followed() {
        let (dir, container) = engagement_dir("close-symlink");
        let outside = std::env::temp_dir().join(format!(
            "ns-victim-close-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&outside, "do not touch").unwrap();
        std::os::unix::fs::symlink(&outside, container.with_extension("nsv.new")).unwrap();
        let err = close(&dir, &container, "phrase", "ACME", Tier::T0, true).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(std::fs::read(&outside).unwrap(), b"do not touch");
        assert!(dir.join("notes.md").exists(), "nothing was shredded");
        let _ = std::fs::remove_file(&outside);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_at_the_rotation_temp_path_is_never_followed() {
        let d = dir("rotate-symlink");
        let path = d.join("engagement.nsvault");
        let source = d.join("notes.txt");
        std::fs::write(&source, "notes").unwrap();
        seal(&[source], &path, "old", &options(Tier::T0)).unwrap();
        let outside = d.join("victim.txt");
        std::fs::write(&outside, "do not touch").unwrap();
        std::os::unix::fs::symlink(&outside, path.with_extension("nsvault.new")).unwrap();
        let err = rotate(&path, "old", "new").unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert_eq!(std::fs::read(&outside).unwrap(), b"do not touch");
        assert!(open(&path, "old").is_ok(), "the old container still opens");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn sealing_two_paths_with_the_same_basename_keeps_both() {
        let d = dir("duplicate-seal");
        std::fs::create_dir_all(d.join("a")).unwrap();
        std::fs::create_dir_all(d.join("b")).unwrap();
        let first = d.join("a/notes.txt");
        let second = d.join("b/notes.txt");
        std::fs::write(&first, "first").unwrap();
        std::fs::write(&second, "second").unwrap();
        let vault = d.join("v.nsv");
        seal(&[first, second], &vault, "p", &options(Tier::T0)).unwrap();
        let opened = open(&vault, "p").unwrap();
        let names: Vec<&str> = opened.files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["notes.txt", "notes-2.txt"], "{names:?}");
        assert_eq!(opened.files[0].1, b"first");
        assert_eq!(opened.files[1].1, b"second");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_rotation_pairs_duplicate_names_by_position() {
        let d = dir("rotate-duplicates");
        let path = d.join("v.nsvault");
        let named = vec![
            ("dup.txt".to_string(), b"first".to_vec()),
            ("dup.txt".to_string(), b"second".to_vec()),
        ];
        seal_memory(&named, &path, "old", &options(Tier::T0)).unwrap();
        let rotation = rotate(&path, "old", "new").unwrap();
        assert_eq!(rotation.files, 2);
        let opened = open(&path, "new").unwrap();
        assert_eq!(opened.manifest.files.len(), 2);
        assert_eq!(opened.files.len(), 2);
        assert_eq!(opened.files[0].0, "dup.txt");
        assert_eq!(opened.files[0].1, b"first");
        assert_eq!(opened.files[1].0, "dup.txt");
        assert_eq!(opened.files[1].1, b"second");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_short_payload_is_an_error_not_a_panic() {
        assert!(parse_payload(b"NSVAULT1").is_err());
        assert!(parse_payload(b"NSVAULT1\0\0").is_err());
        assert!(parse_payload(b"NSVAULT1\0\0\0\0").is_err());
        assert!(parse_payload(b"NOTVAULT\0\0\0\0").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn containers_and_created_directories_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("permissions");
        let a = d.join("a.txt");
        std::fs::write(&a, "x").unwrap();
        let vault = d.join("private/deep/v.nsv");
        seal(&[a], &vault, "p", &options(Tier::T0)).unwrap();
        assert_eq!(
            std::fs::metadata(&vault).unwrap().permissions().mode() & 0o777,
            0o600
        );
        for created in [d.join("private"), d.join("private/deep")] {
            assert_eq!(
                std::fs::metadata(&created).unwrap().permissions().mode() & 0o777,
                0o700,
                "{created:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_hard_link_is_never_shredded() {
        let (dir, container) = engagement_dir("hardlink");
        std::fs::hard_link(dir.join("notes.md"), dir.join("notes-again.md")).unwrap();
        let report = close(&dir, &container, "phrase", "ACME", Tier::T0, true).unwrap();
        assert_eq!(report.shredded, 1, "{report:?}");
        assert!(
            dir.join("notes.md").exists() && dir.join("notes-again.md").exists(),
            "both names for the inode survive"
        );
        assert!(
            report
                .left
                .iter()
                .any(|(path, why)| path.ends_with("notes.md") && why.contains("hard link")),
            "{report:?}"
        );
        assert!(!report.clean, "a plaintext file is still there");
        // The container holds both names and opens.
        let opened = open(&container, "phrase").unwrap();
        assert_eq!(opened.files.len(), 3, "{:?}", opened.files);
        // `shred` itself refuses a hard link rather than destroying the other name.
        let err = shred(&dir.join("notes-again.md")).unwrap_err();
        assert!(err.contains("hard link"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
