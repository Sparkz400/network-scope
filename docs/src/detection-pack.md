# Detection packs

Every packet Network Scope sends can also be described to a defender. `emit` turns the probe database into detection rules for a named sensor, so a blue team can load them before the next assessment instead of finding out afterwards.

```sh
network-scope emit --format text                      # rules for the "lab" profile
network-scope emit --sensor span --family suricata    # wire rules only, for a mirror
network-scope emit --format json > pack.json          # the whole pack, for a SIEM or a report
```

Nothing is sent and nothing is read from the network: a pack is generated from declarations, not traffic.

## What a pack contains

- **Rules** for the requested families. Suricata rules match the probe payload on the probe's ports; Zeek signatures do the same at the flow level. A banner-only probe has no payload to match, so its Suricata rule is behavioural (a threshold) rather than a pretend content match.
- **The sensor profile** the rules were compiled for: `$HOME_NET`, the capture point (`inline`, `span`, `tap`), how much TLS is visible (`full`, `metadata`, `none`), which families are enabled, and whether the scanner's own telemetry reaches the SIEM.
- **Detection debt**: which emissions have no artifact, and why. The reasons are specific — `no-family`, `family-blind`, `tls-invisible`, `renderer-missing`, `unverified` — because "80 % covered" is a number nobody can act on.
- **A digest** over the profile and every rule, so a report can cite exactly which pack it used.

## Two things a pack does not claim

1. **It does not claim a rule fires.** A generated rule starts `verified: false`. Only running it against a capture that proves it — the `--record-wire` capture of the same scan — can flip that, and the module is built so that validation is the next step rather than a footnote.
2. **It never claims a probe is undetectable.** A rule may be absent because the sensor cannot see that traffic under the chosen profile, and the debt entry says which. "Undetectable" would be an evasion claim the tool cannot support.

## Checking a pack against a real capture

A generated rule is a claim. `--verify-capture` turns it into a measurement: point the pack at the pcapng of the same scan (`scan --record-wire`) and Suricata runs the rules over it, reporting which sids fired, which did not, and which fired that the pack did not expect.

```sh
network-scope scan 192.168.1.0/24 --services --record-wire --record scan.pcapng
network-scope emit --verify-capture scan.pcapng --format json > pack.json
```

Without a Suricata on PATH the pack stays `verified: false` and the note says why — it never reports a check it did not run. When the check is clean, the pack's rules are marked verified and the digest changes to cover that fact.

## Sid range

Suricata sids come from `1900000` to `1989999`, derived from the probe's identity so they are stable across runs. Before loading a pack into a production sensor, check the local ruleset's allocation policy: a sid that collides with a feed's is silently shadowed.