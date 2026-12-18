# Web client

The engine already parses HTTP responses. This is the part that *acts* on a web application: a client that fetches, a cookie jar that keeps a session, and URL handling that follows redirects without leaving scope.

```sh
network-scope web get https://app.corp.local/dashboard
network-scope web get https://10.0.0.5/ --insecure      # an internal self-signed host
network-scope web get https://app.corp.local/ --no-follow --max-body 500000
```

## What it is

One request and one response, with every guard a scan needs:

- a **deadline**, a **header cap** (64 KB) and a **body cap** (2 MB by default), so a hostile server cannot make the scanner buffer unbounded data; a cut body is flagged `truncated` rather than passed off as complete
- `Content-Length`, chunked and read-to-close bodies
- **redirects re-checked on every hop**: `web get` follows them only within the same host, so a `Location:` cannot walk the request out of what the operator named. `Client::follow` takes the scope predicate as a parameter, which is what the spider will supply.
- a **cookie jar** per client: host-scoped, `Secure` respected (never sent over plain HTTP), `HttpOnly` treated as "never exposed", capped at 256 cookies
- **TLS with the platform verifier by default**; `--insecure` is a documented choice for the internal self-signed host, not a silent fallback

Every request goes through the same authority path as the rest of the scanner: the client takes a `Permit<Observe>` and writes through `wire::write_all`, and the **request head** (never the body) goes to the sent log.

## The spider

```sh
network-scope web crawl https://app.corp.local/ --pages 200 --depth 3 --delay 50
network-scope web crawl https://app.corp.local/ --format json > crawl.json
```

A breadth-first crawl on top of the client, deliberately conservative:

- **same origin** only (scheme, host and port of the start URL). A link to another host is recorded in `links`, not followed.
- **`robots.txt` respected** unless `--no-robots`: the `User-agent: *` group, `Disallow` prefixes and `*` wildcards. `Allow` overrides are **not** implemented, and the report says so — the subset errs toward not fetching.
- **bounded**: `--pages`, `--depth`, a 32 MB byte budget and `--delay` between requests. The crawl stops at whichever limit comes first and says which.
- **collects** pages (status, title, size, time), distinct links, and forms with their field names and kinds — which is what the oracles need.

Nothing is executed and nothing is submitted: the spider is a reader.

## The discovery pass

```sh
network-scope web discover https://app.corp.local/ --pages 100 --max-probes 60
network-scope web discover https://app.corp.local/ --no-probes --format json
```

Crawls, then reads each page again for the checks (the crawl keeps a summary, not the response — the report says so). What it observes:

| Observation | What it does **not** prove |
| --- | --- |
| a parameter comes back **verbatim** (metacharacters intact) or **escaped** | that it lands in an executable context — *a reflection is not an XSS* |
| a parameter reaches `Location:` unconstrained (probed with `//network-scope.invalid/`, **never followed**) | that a browser would navigate — same-origin rules, referrer checks and client policy sit between |
| a security header is **absent from this response** | that the app is unprotected — a proxy may add it, another response may carry it |
| the body has the `Index of /` shape | that the listing exposes anything sensitive |
| `OPTIONS` names methods | that they are reachable unauthenticated, or that any is dangerous |

Every finding is a triple: what was observed, what that proves, and what it does not. The probes are `GET` and `OPTIONS` only, bounded by `--max-probes`, and no form is ever submitted.

## The one action that changes the target

`web mutate` is the only web command with a durable side effect, and it needs `--policy lab` or `--max-hazard mutate`. It runs a round trip rather than a blind write:

```sh
network-scope web mutate https://app.corp.local/uploads/file.txt --policy lab
network-scope web mutate https://app.corp.local/uploads/file.txt --policy lab --dry-run
```

1. `PUT` a random `ns-mutate-<token>.txt` beside the target path,
2. `GET` it back and check the marker is what was written,
3. `DELETE` it, then `GET` again to confirm it is gone.

The **cleanup outcome is its own verdict** — `deleted`, `still-present`, `not-attempted`, `not-needed` — because "I wrote something and I am not sure what happened to it" must never be reported as success. A run that leaves the file behind **exits non-zero** and says to remove it by hand.

The preset decides the cleanup policy (D5): `standard` and `lab` clean up (`always`), `yolo` records the intent and does not run it (`never`); `--cleanup on-failure` cleans up only when a step failed. `--dry-run` prints the exact plan and sends nothing.

What a successful round trip proves: the path accepts a write and serves it back. What it does not prove: that another user can reach it, that it persists, or that anything placed there is executed.

## What is not implemented

Nothing in the request path is silent: a value that cannot be judged (a redirect outside the origin,
a name that does not resolve for the scope check) is refused with a reason rather than sent. The
vulnerability oracles beyond the discovery pass are the next increment.

## HTTP/2

When a TLS server negotiates `h2` through ALPN, the client speaks HTTP/2 rather than refusing it:
the connection preface, SETTINGS (and the acknowledgement), the request as a HEADERS block with
the `:method`, `:scheme`, `:authority` and `:path` pseudo-headers, DATA frames when there is a body,
and a response assembled from HEADERS (CONTINUATION included) and DATA. `RST_STREAM` and `GOAWAY`
become ordinary errors, `PING` is answered, and `WINDOW_UPDATE` credits what the client consumed.

Header compression is HPACK: the static table, a per-connection dynamic table with eviction, integer
and string primitives, and the Huffman code from RFC 7541 Appendix B. The decoder enforces what a
hostile server might otherwise exploit — a table size update only at the start of a block and never
above what we advertised, no index outside the tables, no EOS symbol inside a literal, valid
padding, and a decoded-header budget, because an indexed field can be one byte on the wire and
kilobytes in memory.

The exchange has the same deadline as HTTP/1.1 (a frame loop is not a place to wait forever), a
frame cap, and it stops re-crediting the peer once the body is cut. `END_STREAM` on the response
HEADERS ends the exchange, so a 204 or 304 does not wait for a DATA frame that will never arrive.

What it deliberately does not do: multiplexing (one request per connection, which is what a scan
does), server push, priorities, and stream-level flow control beyond the peer's initial window — a
response that outlives the window is reported as truncated instead of being granted unbounded credit.
Cleartext HTTP stays HTTP/1.1: there is no `h2c` upgrade, because a scan should not silently change
protocol mid-connection.
