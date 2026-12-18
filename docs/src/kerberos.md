# Kerberos: roastable principals

The question a red teamer and a blue teamer both need answered: **which accounts does the KDC answer without pre-authentication?** Those are the AS-REP-roastable ones — an attacker asks for a ticket and gets a blob encrypted with the user's password-derived key, offline-crackable. This command asks the question and keeps *none* of the answer's encrypted part.

```sh
network-scope kerberos asrep --kdc 10.0.0.10 --realm CORP.LOCAL --users alice,bob
network-scope kerberos asrep --kdc 10.0.0.10 --realm CORP.LOCAL --user-file names.txt
```

## What is sent

One `AS-REQ` per principal, **without** `PA-DATA` — no pre-authentication, exactly what a client sends first. Hand-encoded DER (RFC 4120 uses `DEFINITIONS EXPLICIT TAGS`, so every context field wraps its inner type), UDP to port 88, with a TCP retry when the KDC answers `KRB-ERROR 52` ("response too big").

It is an `Elicit` action: a guess that the KDC answers, never a mutation, and the sent log records it as `auth-bind` with the principal.

## How the answer is read

| Answer | Meaning |
| --- | --- |
| `AS-REP` (application 11) | the account exists **and** has pre-authentication disabled — roastable |
| `KRB-ERROR 25` (`PREAUTH_REQUIRED`) | the account exists; pre-authentication is on |
| `KRB-ERROR 6` (`C_PRINCIPAL_UNKNOWN`) | no such principal |
| silence / unreadable | inconclusive — never reported as a finding |

## The directory: both roast kinds at once

```sh
network-scope kerberos directory --ldap 10.0.0.10 --base dc=corp,dc=local
network-scope kerberos directory --ldap dc1 --base dc=corp,dc=local \
    --user 'CORP\alice' --password-env NETWORK_SCOPE_PASSWORD   # when anonymous search is off
```

One LDAP search (anonymous bind by default) under the base, asking for users with `sAMAccountName`, `servicePrincipalName`, `userAccountControl` and `distinguishedName`. The result splits into the two roast classes:

- **AS-REP roastable** — `userAccountControl & 0x400000` (DONT_REQ_PREAUTH): a ticket can be had without pre-authentication.
- **Kerberoastable** — a non-empty `servicePrincipalName`: any authenticated user can request a service ticket and crack it offline.

Disabled accounts (`0x2`) are excluded from both lists — a disabled account is not usable as is — and the report says what to fix: require pre-authentication, replace user service accounts with managed service accounts, rotate the rest.

## Certificate templates (ADCS)

```sh
network-scope kerberos adcs --ldap 10.0.0.10 --domain corp.local
network-scope kerberos adcs --ldap dc1 --base "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local"
```

Reads the certificate templates and reports the ones that hand out a domain login:

- **ESC1** — `msPKI-Certificate-Name-Flag & 0x1` (enrollee supplies the subject), a client-auth (or any-purpose, or absent) EKU, no manager approval (`msPKI-Enrollment-Flag & 0x2`) and no authorised signatures. Request a certificate for *any* user and present it.
- **ESC2 candidate** — an any-purpose EKU without the ESC1 name flag: the certificate is usable for anything.
- **ESC3 candidate** — the Certificate Request Agent EKU: enrol on behalf of another principal.

**Deliberately not evaluated**, and the report says so every time: **ESC4** (template ACL writable — the security descriptor is not decoded), **ESC5–ESC8** (CA configuration, CA ACLs, HTTP enrolment), and whether the current principal *can* enrol. A misconfigured template and a principal able to use it are two different facts, and only the first is reported.

No certificate is requested and nothing is captured (D6).

## D6: detection by default, capture only on request

By default the command **detects and captures nothing**: the AS-REP is classified by its presence, the raw answer is dropped as soon as it is classified, and the report says no hash was captured.

Capturing is a separate, explicit path:

```sh
NETWORK_SCOPE_VAULT_PASSPHRASE=... network-scope kerberos asrep \
    --kdc 10.0.0.10 --realm CORP.LOCAL --users alice \
    --capture-hashes --vault engagement.nsvault --engagement ACME
```

The rules that make the exception safe:

- **`--capture-hashes` requires `--vault`.** A capture without an encrypted destination is refused, because a blob on stdout or in a plain file is a leak.
- The blob goes **straight into the vault container in memory** — never to a plain file first. The container is written at tier 0; a hash-only tier is refused, since a receipt is not a hash.
- The output names **that** something was captured and **where**, never the bytes: not to the text report, not to JSON. JSON carries `captured_hashes` as a count only. The blob type's `Debug` form redacts it too, so a stray `{:?}` cannot print it.
- The passphrase comes from `NETWORK_SCOPE_VAULT_PASSPHRASE`, never the command line.

What remains the operator's responsibility: the passphrase and the container's handling. That is the residual risk of keeping a secret at all, and it is named rather than hidden.

## What an operator should know before running it

The middle answer is an **account-existence oracle** as much as the first is a finding. Running this against a production domain generates logon events a defender can see, and a large `--users` list is enumerating. The command caps a run at 500 principals and reports the count it asked about.

The remedy is the finding's other half: require pre-authentication on the account, or rotate its password twice (the second rotation invalidates tickets derived from the old key).

## The CA side

A misconfigured template is not exploitable by itself: a **certificate authority has to publish it**.
`kerberos adcs --domain corp.local` therefore reads both halves of the ADCS picture:

- the templates under `CN=Certificate Templates,…` (ESC1 with all four preconditions, ESC2/ESC3
  candidates), and
- the **enrolment services** under `CN=Enrollment Services,…` — one `pKIEnrollmentService` object per
  CA, with its host name and the templates it publishes.

Each CA is linked to the flagged templates it publishes, and that link is the finding: *this CA
would issue a certificate under a template with ESC1 conditions*. A flagged template that no CA
publishes stays visible but conditional, and when the CA base cannot be read the report says so
(`authorities_unknown`) instead of implying the templates are exploitable.

Still not evaluated, and said in the report: ESC4 (the template security descriptor is not decoded),
ESC5–ESC8 (CA configuration, CA ACLs, HTTP enrolment), and whether the current principal can actually
enrol. Reading a CA is not requesting a certificate: nothing is enrolled and nothing is captured (D6).
