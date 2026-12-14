# Engagement vault

The inventory this tool builds is the best target map in the building: who the domain controller is, which OT endpoints accept writes, which hosts expose RDP, who owns what. A vault is how an engagement leaves a laptop without becoming the next incident.

```sh
export NETWORK_SCOPE_PASSPHRASE='…'          # never on the command line
network-scope vault seal scan.db hosts.csv \
    --output acme-q4.nsv --engagement acme-q4 --tier 1
network-scope vault info acme-q4.nsv          # no passphrase needed
network-scope vault verify acme-q4.nsv
network-scope vault open acme-q4.nsv --output ./restored
network-scope vault shred acme-q4.nsv
```

The passphrase is read from the variable named by `--passphrase-env` (default `NETWORK_SCOPE_PASSPHRASE`) so it stays out of shell history and the process list.

## Tiers

The tier is a **projection before encryption**, not a promise about what happens to the file afterwards:

| Tier | Content | File names |
| --- | --- | --- |
| 0 | every file, byte for byte | yes |
| 1 | UTF-8 files with MAC addresses redacted; a binary file is refused | yes |
| 2 | metadata and SHA-256 only | yes |
| 3 | SHA-256 only | no |

Tier 1 refuses a binary file instead of pretending to scrub it: a SQLite image cannot have its addresses redacted by a regex, so the honest answer is to export it at tier 2 or to keep it at tier 0 deliberately.

## Format

```text
preamble (120 bytes)
  magic "NSCV" | version | tier | reserved
  engagement id (16) | created | expires | PBKDF2 iterations | salt (16)
  sealed data key: nonce (12) | ChaCha20-Poly1305(KEK, 32 + tag)
body
  repeated: u32 length | ChaCha20-Poly1305(DEK, chunk)
```

- The **key encryption key** is PBKDF2-HMAC-SHA256 (400 000 iterations) over the passphrase and the header salt.
- The **data key** is random per container and is sealed under the KEK. Rotating a passphrase means re-sealing a 60-byte header, not re-encrypting the engagement.
- The header is the **associated data** for the key wrap, so editing the tier or the engagement id breaks the wrap rather than silently downgrading the container.
- Each chunk is bound to the tier, its index and the header digest: a chunk cannot be moved between containers or reordered.

`vault info` reads the header without the passphrase (it holds no content); `vault verify` decrypts every chunk and keeps nothing.

## `vault audit`: what the engagement hands an attacker

```sh
network-scope vault audit                 # latest complete scan
network-scope vault audit 42 --format json
```

Reads a stored scan the way an adversary would and ranks it: a directory controller, an industrial endpoint, a name-lookup responder, interactive remote access, an exposed data store, a management service, an appliance. Each finding says **why it is worth something** and **what the next move is** — "relay a coerced SMB authentication to this controller", "read its identity read-only, then diff the register blocks against a baseline". Nothing is sent: it is an analysis of a snapshot, so it runs on an air-gapped machine.

The audit is also the argument for the vault: it shows the operator, concretely, what the file they are about to seal contains.

## What shred proves

`vault shred` overwrites the container once with random bytes, syncs, and removes it — and returns a receipt with the pre-shred digest and the digest of the overwrite. That proves **key destruction**: the key material in that file is gone. It does not prove **bit destruction** — SSD wear-levelling, copy-on-write filesystems, snapshots and backups may retain ciphertext. The receipt says so in its own words, so an auditor is not told more than the step supports.

## Rotating the passphrase

```sh
NETWORK_SCOPE_VAULT_PASSPHRASE="old" NETWORK_SCOPE_VAULT_NEW_PASSPHRASE="new" \
    network-scope vault rotate --vault engagement.nsvault
```

Re-seals the engagement under a new passphrase, keeping its tier, name and expiry. Both passphrases come from environment variables, never the command line.

The order matters, because a failed rotation must not cost the engagement:

1. open with the old passphrase (a wrong one fails here, with the file untouched),
2. seal a **new** container beside it with a fresh salt and data key,
3. **verify the new container with its new passphrase**,
4. only then replace the old file, keeping it as `.replaced` until the swap succeeds.

A rotation to the same passphrase is refused (nothing would change), and so is an empty one. The receipt carries the file count and both digests — never a passphrase.

## Closing an engagement

Sealing is not the same as *being* sealed: an engagement is a working directory, and reports,
exports, captures and notes accumulate in it while the work happens. `vault close` closes that gap.

```console
network-scope vault close DIR --vault engagement.nsvault --engagement ACME
network-scope vault close DIR --vault engagement.nsvault --dry-run   # what would be sealed
network-scope vault close DIR --vault engagement.nsvault --keep-plaintext
```

It walks the directory (eight levels, ten thousand entries), seals every regular file into the
container — merging with what the container already holds, so closing twice stores one copy of each
file, and a name clash with different content keeps both — then **verifies** the new container before
it replaces the old one and **shreds** the plaintext originals. A file that cannot be verified inside
the new container stops the close with the plaintext still in place; the container is written beside
the old one and swapped only after it verifies.

What it refuses to do is as important: a **symlink is never followed** (it could point outside the
engagement) and is reported instead; temporary files (`.tmp`, `.new`, `~`, `.DS_Store`) are left
alone; the container itself is excluded. The command exits **1 while any plaintext remains**, so a
script that closes engagements cannot report success with evidence lying around.

Shredding overwrites each file once and removes it. That proves key destruction, not bit destruction:
SSD wear-levelling, snapshots and backups can retain ciphertext. The report says so, and `--keep-plaintext`
skips it without pretending the directory is clean.
