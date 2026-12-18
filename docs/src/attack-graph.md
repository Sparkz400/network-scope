# Attack graph

A scan tells you what is on the network. The graph tells you what the scan says about how one asset leads to another — and, just as importantly, what it does not say.

```sh
network-scope graph                       # latest complete scan, as text
network-scope graph 42 --format dot --output graph.dot
network-scope graph 42 --from service:10.0.0.20:445 --to tier0
```

## What is in it

- **Nodes**: hosts and the services they expose. A port that the audit already knows as a tier-0 authority, an OT endpoint, a data store, remote access or a management service becomes a typed node.
- **Edges**, each with the observation that produced it and the **hazard class** of taking it:
  - `exposes` — a host runs this service (observed port)
  - `lateral` — SMB relay candidate to a controller, or remote access reachable from the scanned segment
  - `reads-data` / `reads-process` — a data store or an industrial protocol is readable

A path from `service:10.0.0.20:445` to a `tier0` node comes back with every edge's evidence and the riskiest hazard on the path, so each step is checkable rather than asserted.

## What it deliberately does not say

Every report prints these, because a graph is easy to over-read:

- **Edges are potential.** The scan saw both endpoints; it did not prove the move succeeds. `lateral` means "this SMB service and that controller", not "relay succeeded".
- **Firewall rules between segments are invisible** to a scan. An edge means both hosts answered, not that the path is open.
- **No credential on any edge is assumed to work.** Credential-derived edges come with the authenticated checks work, and they will carry their own evidence.
- **One snapshot, no time.** The graph is a moment, not a sequence.

`No path observed` is reported as exactly that — with the sentence that it is not proof the path does not exist.

## Export

- `--format text` — nodes, edges, evidence, and the limits above
- `--format dot` — Graphviz; ids are escaped and the layout is `rankdir=LR`
- `--format json` — the `network-scope/attack-graph/v1` envelope, with the same nodes/edges, citable by a report

## Growth across scans

One graph is a snapshot; the interesting question is often what changed. `--base OLD_ID` compares the
graph of a scan against the graph of an older one:

```console
network-scope graph 57 --base 41
network-scope graph 57 --base 41 --format json
```

It reports hosts and services that appeared and went away, reachability (`exposes`, `lateral`,
`reads-data`, `reads-process`) that appeared or disappeared, and — the part that matters most — **new
ways to a tier-0 authority** that the older graph did not show, each with the riskiest hazard on the
path and the path itself.

Both limits are printed with the report, because they are structural: each side is **one snapshot**, so
"appeared" means *present now and absent then* — a host that was off during the base scan looks exactly
like a new one, and a path that "went away" may have been closed by a firewall the graph cannot see. And
an edge is **potential** reachability, not a proven move.

## Crossing a segmentation boundary

A declared segmentation model says which zones may talk to which. Given one (`--zones FILE`, the
same file format `segmentation check` uses), the graph marks every edge that crosses a boundary:

```console
network-scope graph 57 --zones network.json
```

Each edge carries `zone_from`, `zone_to`, `crosses_zone` and `conduit_declared`. The report separates
two facts that are easy to conflate:

- a **crossing** — the two endpoints are in different declared zones and the observed services can
  reach each other;
- an **undeclared crossing** — the model declares no conduit between those zones at all. That is a
  contradiction between what was observed and what the network is supposed to allow, which is what a
  segmentation review is looking for.

Nodes whose addresses fall in no declared zone are listed as `unzoned`, so an incomplete model is
visible rather than silently treated as "allowed". And the limit is printed with the report: a
crossing says the observed services can reach each other, **not** that a hop succeeded — a firewall
the scanner cannot see may sit between them.
