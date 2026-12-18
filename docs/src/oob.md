# Out-of-band listener

Some findings can only be proved by making the target come *to us*: a blind command injection that runs `curl`, an SSRF that resolves a name, a template that renders an image URL. Those payloads carry a token, and the listener is where the token comes back.

```sh
network-scope oob listen --port 8080 --dns-port 5353 --seconds 120
# Out-of-band listener on token 8f3a2c1d4b5e6f70
#   callbacks: http://127.0.0.1:8080/8f3a2c1d4b5e6f70/, 8f3a2c1d4b5e6f70.callback.test
```

## What it is

A passive HTTP and DNS listener that records callbacks and whether they carried the engagement's token. It **never proxies, forwards or echoes**: an HTTP request is read and dropped (answered with a fixed harmless line), and a DNS question is answered `NXDOMAIN`. It sends nothing on its own, so its hazard class is `Observe` — a listener is a defensive surface, not an offensive one.

## Guards, because a listener is an attack surface

- **Loopback by default.** `--bind 0.0.0.0` (or any non-loopback address) requires `--allow-non-loopback` and the refusal says exactly what that means.
- **A read has a deadline and a byte cap** (8 KB, 3 s per request): slowloris and oversized bodies are dropped, not buffered.
- **`--max-hits N`** (default 50) stops the report growing; after that the listener still answers, it just stops recording.
- **Unknown tokens are counted, not recorded.** A scanner that finds the port cannot fill the engagement's report with its noise.
- **Every detail is a `DeviceText`**: what comes back is attacker-controlled, and it is escaped before it reaches a report line. A callback whose User-Agent contains an ANSI escape cannot rewrite the terminal.

## DNS: proof of lookup without becoming a resolver

The DNS mode parses a single-question query, records the name and qtype, and answers `NXDOMAIN` with the transaction id preserved. That is enough to prove a target resolved an attacker-supplied name, and it deliberately does not answer `A` records: this listener is not a service anyone can use.

## What is not here yet

An SMB callback listener, an HTTPS listener with a self-signed certificate (for payloads that only make TLS callbacks), and automatic correlation of a callback with the payload that planted it (the token already carries the engagement, and the plan's correlation step comes with the attack graph).

## Tying a callback to a payload

A callback that carries only the engagement token proves the *path* works, not *which probe* worked.
Put a payload id in the URL instead:

```console
network-scope oob url --payload sqli:10.0.0.5:8080 --token 8f3a2c1d4b5e6f70
# http callback: http://127.0.0.1:8080/8f3a2c1d4b5e6f70/sqli:10.0.0.5:8080
```

Inject that URL. When the target fetches it, the listener records the hit with `[payload
sqli:10.0.0.5:8080]`, and the report ends with a correlated view — which payloads called back and how
often. A hit that names only the token is grouped as `(no payload id)` with the reading spelled out:
the callback path works, the attribution does not.

The id is sanitised to letters, digits, `-`, `_`, `.` and `:` before it goes into the URL, so a
hostile id cannot add a path segment, a query or a fragment; and because the id comes back from the
wire, it is a `DeviceText` and is escaped when printed, exactly like the request itself.
