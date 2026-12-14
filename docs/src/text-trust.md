# Text trust

Every string that arrives from the network is attacker-controlled: a banner, a host name, an SNMP description, an NTLM challenge field, a certificate subject. The engine treats them as a different kind of thing from text the operator wrote, because otherwise a hostile device gets to write the report.

Two types, in `core/src/text.rs`:

- **`DeviceText`** — built only through `DeviceText::new`, which strips control characters and bidi overrides, trims and caps the value. `Debug` prints the escaped form, so a log line or a test failure cannot carry a terminal escape.
- **`OperatorText`** — built only through `from_operator` (a typed argument or config value) or `from_import` (a file the operator provided). **There is no conversion from `DeviceText` to `OperatorText`**: a doc test that tries one fails to compile.

## Rendering

`escape` is the canonical transform for putting a device value into a line: `\n`, `\r`, `\t` become visible escapes, other controls become `\xNN`, bidi and zero-width characters are removed, and `"`, `\` and `` ` `` are escaped so the value cannot break a quoted, JSON-ish or Markdown frame.

`frame(label, value)` renders `label: [device] …`, capped at 240 characters, so a 4 KB banner cannot become a line of the summary.

`escape` does not make a value *safe* — it makes it **unable to change structure**. What a reader does with the text afterwards is still the reader's problem, which is why the MCP surface marks a whole result as untrusted rather than escaping individual fields.

## Where it is enforced today

- Scripts and alert scripts receive device text through `clip`, which now escapes before truncating: a value cannot smuggle a line break, an ANSI sequence or a backtick into a script argument, a finding title or a note.
- A **name may only be declared by an import**. A ratchet test scans the source for `IdKind::DeclaredName` and fails if it appears outside the import path and the type's own module, so the one laundering edge in the identity model — a device claiming a name the operator "declared" — cannot be reopened without a deliberate diff.

The remaining sinks (report prose, CSV/HTML exports) are the next increment; the types exist so they can be migrated one at a time without a big-bang rewrite.