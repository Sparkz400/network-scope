# Plugin modules

A module is a WebAssembly file plus a manifest. It runs in a sandbox with **no ambient authority**: the manifest declares which techniques it needs, and the host refuses to instantiate anything whose declaration exceeds the permit it was given.

```sh
network-scope module check ./plugins/my-check      # validate, do not run
network-scope module run ./plugins/my-check        # run under the effective policy
```

## The directory

```
plugins/my-check/
  manifest.json
  module.wasm        # or module.wat for development
```

```json
{
  "name": "my-check",
  "version": "0.1.0",
  "abi": 1,
  "capabilities": ["http"],
  "entry": "run"
}
```

`limits` is optional; the host clamps it:

```json
"limits": { "fuel": 200000000, "memory_bytes": 16777216 }
```

`capabilities` are technique ids from the policy set (`http`, `smb-login`, `socks-pivot`, …). The manifest's hazard is the highest hazard among them, and `module run` under `--policy standard` refuses a module that declares `wol` (mutate) before it is instantiated. A name or entry containing anything but letters, digits, `-`, `_` and `.` is refused, so a manifest cannot name a path outside its directory.

## The ABI

Two host functions, and nothing else:

- `ns.emit(ptr: i32, len: i32)` — hand one line of JSON to the host: the module's entire output channel.
- `ns.abi() -> i32` — the ABI version, so a module can refuse a host it does not know.

There is **no WASI**. A module cannot read a file, open a socket, read the clock or spawn a process, because the linker defines only those two imports — an unexpected import is an instantiation error, not a warning. (A module importing `wasi_snapshot_preview1.fd_write` fails to instantiate; there is a test for exactly that.)

The entry point is exported as `run`, takes nothing and returns nothing.

## ABI reference

Version 1, negotiated in two directions.

**Module → host.** `manifest.abi` must be exactly the version the host speaks (1). A mismatch is
refused during `module check` and `module run` with the two versions named, never silently run.

**Host → module.** `ns.abi()` returns the same number, so a module can refuse a host it does not
understand before it does anything.

### Imports (the complete linker surface)

| Import | Signature | Contract |
| --- | --- | --- |
| `ns.emit` | `(ptr: i32, len: i32) -> ()` | Copies `len` UTF-8 bytes from the module's memory at `ptr` and appends them as one line. An out-of-bounds range or non-UTF-8 bytes is a trap, reported as a run error. |
| `ns.abi` | `() -> i32` | The host's ABI version. |

No other import resolves. The module has no WASI, no clock, no filesystem, no sockets, no arguments,
no environment and no return value from `run`: everything it can learn, it learns from the host and
everything it can say, it says through `ns.emit`.

### Emission contract

One JSON object per line:

```json
{"kind":"header-missing","detail":"Content-Security-Policy absent on /admin"}
```

- `kind` is a short, stable label; `detail` is one line of prose.
- A line that is not such an object is kept verbatim in `unparsable` — it is reported, not dropped,
  because an unparsable line is usually a module bug the operator needs to see.
- Emission is bounded: 4096 lines and 1 MiB of kept output; beyond that the run reports `truncated`
  and stops adding.

### Bounds (clamped, never trusted)

| Value | Manifest may ask for | Host ceiling |
| --- | --- | --- |
| fuel | `limits.fuel` (default 200,000,000) | 5,000,000,000 |
| linear memory | `limits.memory_bytes` (default 16 MiB) | 64 MiB |
| emitted lines | — | 4,096 |
| kept output | — | 1 MiB |
| module file | — | 16 MiB |

Exhausting fuel ends the run with an error, it does not hang the scanner; exceeding memory fails the
grow. A module's output is untrusted text (`DeviceText`), rendered as data — the same rule as every
string that comes from a target.

## What the host enforces

| Bound | Enforcement |
| --- | --- |
| instructions | fuel metering — an infinite loop stops with an error instead of hanging |
| memory | a store limiter caps linear memory and table growth |
| output | byte and line caps on `ns.emit`; exceeding them sets `truncated` |
| schema | each emitted line must be `{"kind": "...", "detail": "..."}`; anything else is reported in `unparsable`, never silently dropped |

## `check` versus `run`

`module check` parses the manifest, validates the ABI, name, entry and capabilities, loads the module
and verifies the entry point exists — it instantiates nothing and executes nothing. `module run` does
the same and then instantiates under the policy permit and runs `run` once. Both refuse a capability
above the effective ceiling before any code is instantiated: the refusal is a policy decision, not a
runtime surprise.

## What a module is not

A module's output is untrusted text. The report layer shows the findings as data and does not interpret them as instructions — the same rule as every other string that comes from a target.
