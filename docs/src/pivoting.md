# Transport and pivoting

A pivot is how a scanner reaches a network it was not placed in: dial through a proxy on a foothold host, and the segment on the far side becomes scannable. In this tool a pivot is a traversal of a trust boundary, not an observation — so it carries the `Traverse` hazard class, and that has consequences below.

## Routes

A route is an ordered list of SOCKS5 proxies, nearest first:

```sh
network-scope route parse socks5://10.0.0.5:1080,socks5://10.0.0.9:9050   # no traffic
network-scope route check socks5://10.0.0.5:1080 --target 10.9.0.10:443
```

`route parse` validates a route offline. `route check` dials the whole chain and reports the round trip: connect to the first hop, one `CONNECT` per further hop, then one `CONNECT` to the target — each carrying the connection one boundary further.

SOCKS5 is implemented with **no authentication** and with **username/password** (RFC 1929). The
user goes in the route; the password never does:

```console
export NETWORK_SCOPE_SOCKS_PASSWORD='…'
network-scope route parse socks5://scan@10.0.0.5:1080
```

A password written into the route (`socks5://user:pass@host`) is refused with the variable to use
instead, because a command line is visible in the process list and the shell history. When a hop names
a user and the variable is missing, the connection is refused before it is attempted — a silent
fall-back to "no authentication" would surface as a confusing failure at the proxy. A proxy that
chooses a method the route did not offer is named, not guessed at.

`BIND` and `UDP ASSOCIATE` are not implemented: a scan over a pivot is TCP, and a UDP path that cannot
be tested against a real proxy would be worse than an absent one.

## Scanning through a route

`--route` on a scan sends every TCP connection through the chain: service detection, TLS, SMB and the probe database all traverse it, because they all dial through the same gate. The route is part of the run's settings, so it is in the snapshot, in the JSON export, and in the dry run before a packet leaves:

```sh
network-scope scan 10.9.0.0/24 --services --route socks5://10.0.0.5:1080 --dry-run
# route: every TCP connection goes through socks5://10.0.0.5:1080
```

UDP probes do not traverse a route (SOCKS5 UDP ASSOCIATE is not implemented); a scan that needs UDP across a pivot is out of scope for now, and the tool does not pretend otherwise.

OT identification and `ot-read` are the same case and are refused outright when `--route` is set:
the identification pass includes UDP protocols (BACnet Who-Is, FINS over UDP) and a raw DCP frame
that a SOCKS5 CONNECT cannot carry, and sending only the TCP half directly would put the scanner's
own address on the wire the route was meant to hide.

## Hazard and consent

Both `route check` and `scan --route` are explicit, so typing them is the consent — the same rule that lets `wol` and `dcp` work under the default policy. The one exception is `--policy strict`, where "observe only" means exactly that and the pivot is refused with the ceiling named:

```text
socks-pivot is traverse (reaches a network through a foothold or proxy), above the observe ceiling;
raise it with --max-hazard traverse
```

The permit is threaded into `transport::dial` rather than checked by the caller, so a future caller cannot forget it: a connection through a route is impossible without a `Permit<Traverse>`.

## What a route does not do

It does not change the scope. A route moves packets; the scope guard still decides which addresses may be touched, and a per-hop scope check (does this hop's network include the target?) is on the roadmap rather than in this build.
