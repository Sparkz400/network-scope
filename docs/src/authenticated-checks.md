# Authenticated checks and the lockout preflight

An authenticated check answers one question: does this credential work? A spray answers a different one — does *any* of these thousands of guesses work — and it is how an organisation gets locked out of its own domain.

This build implements the first, and gates the second behind a preflight that will not run without the domain's lockout policy.

## Credentials

```sh
export NETWORK_SCOPE_PASSWORD='…'            # never on the command line
network-scope auth-check --target 10.0.0.10 --user 'CORP\alice' \
    --password-env NETWORK_SCOPE_PASSWORD --lockout-threshold 5

network-scope auth-check --target 10.0.0.10 --creds creds.txt --lockout-threshold 5
```

A credential file is one `user:password` per line (`DOMAIN\user:password` sets the domain, `#` starts a comment, and a password may contain colons — the split is on the first one). Passwords are taken literally, including leading or trailing spaces.

The password never appears in output: `Secret` zeroes its bytes on drop, has no `Display`, its `Debug` is `<redacted>`, and it does not implement `Serialize` — so a structure holding one cannot be written to JSON by accident. The report names principals only.

## The protocol

`auth-check` performs one **LDAP simple bind**: a `BindRequest` in an `LDAPMessage`, one `BindResponse`, and the result code.

- `0` → the credential is valid
- `49` → the server rejected it
- `8` (`confidentialityRequired`) → the server refuses cleartext binds; the answer says so and the attempt is **not** retried, because retrying in cleartext is exactly what a defender is asking you not to do

It is an `Elicit` action, recorded in the sent log as `auth-bind` and **without the request bytes** — a sent log that contained the password would defeat the vault.

## SMB: the check that matters in a domain

```sh
network-scope auth-check --protocol smb --target dc1.corp.local:445 \
    --user 'CORP\alice' --password-env NETWORK_SCOPE_PASSWORD --lockout-threshold 5
```

The exchange is the real four-message SMB2 sequence over one connection: `NEGOTIATE`, `SESSION_SETUP` with a SPNEGO-wrapped NTLM Type 1, the server's Type 2 challenge, and `SESSION_SETUP` with the Type 3 response computed from the password (MD4 → NT hash, HMAC-MD5 → NTLMv2 response, plus the blob that carries the client challenge and timestamp).

The answer is the SMB2 status, and the three that matter get their own sentences:

| Status | Meaning |
| --- | --- |
| `0xC000006D` | the credential is wrong |
| `0xC0000234` | **the account is locked** — "stop spraying it" |
| `0xC0000072` | the account is disabled (the password was probably right) |
| `0xC0000071` | the password is expired |

`--protocol smb` defaults the port to 445 and is a separate technique (`smb-login`, `Elicit`), so `--only`/`--skip` and the hazard ceiling can treat it differently from an LDAP bind. The session-setup request is never written to the sent log: it is a value derived from the password.

## The preflight (D7)

The preflight is a pure function, and its rule is blunt:

| Lockout policy | Result |
| --- | --- |
| **unknown** | **refused** — "read it first, then assert it with `--lockout-threshold N`" |
| threshold `n` (n ≥ 2) | at most **n − 1** attempts per account, one below the lock |
| threshold `1` | **refused** — a single attempt can lock the account |
| `0` (lockout disabled) | allowed, bounded by the total budget |

`--lockout-threshold 0` is how an operator states that the domain disables lockout; it is not the default, because assuming a policy is how accounts get locked.

The plan is enforced at runtime by a ledger: each attempt is counted against its account and against the total, and the runtime refuses the attempt it would have to make to exceed either limit. When the domain policy becomes readable (an anonymous LDAP read of the lockout attributes), that becomes the source instead of `--lockout-threshold`, and the row changes from *operator-asserted* to *domain-policy*.

## Spraying a list

```sh
network-scope auth-check --target 10.0.0.10 --creds creds.txt \
    --spray --lockout-threshold 5
```

`--spray` tries each credential under the recorded plan. `--attempts N` is **per account**; the total budget is `N × accounts`, capped at 10 000. Each attempt is counted against its account and against the total, and the runtime refuses the attempt that would exceed either. The spray stops at the first success, reports which account worked, and lists the ones it did not try — `--spray-all` keeps going, but never past the caps.

A credential list without `--spray` is refused rather than tried silently: the default is one check of one credential.

## What is not here yet

WinRM authentication and hash capture (D6: detected by default, captured only behind `--capture-hashes`, vault-encrypted, never in JSON). The preflight is written to serve all three.
