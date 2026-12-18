# Backtesting the rules

A rule change is a claim: *this scan would have found more*, or *this one would have been quieter*.
`backtest` tests the claim against the scans already in the inventory.

```console
network-scope backtest --days 30            # the window, 30 days by default
network-scope backtest --days 90 --keep 200 # examine at most 200 scans
network-scope backtest --format json
```

For every stored scan in the window it re-runs **today's** rules over that scan's snapshot and
compares the result with the findings the scan stored when it was saved:

- **would fire now** — a finding the current rules raise that the scan did not report;
- **no longer fires** — a stored finding the current rules no longer raise;
- the per-rule table gives both counts plus how many scans each side touched.

Deltas are newest first, and the per-rule table is ordered by severity, so the report opens with
what matters. A run in which nothing differs says so in one line: that is a passing test, not an
empty report.

## The two limits, stated rather than hidden

**A scan stored rule *output*, not raw observations.** A rule can only be backtested if the data it
reads was stored with the scan. Rules that fire on the snapshot (open ports, service identity, TLS
observations) are fully backtestable; a rule that would need a probe the scan did not run cannot be
judged from the inventory. Scans saved before the research tables existed have no stored findings at
all: they are counted in `without_stored_findings` and their deltas are *not* claimed, because
"no stored finding" there means "nothing was recorded", not "the old rules found nothing".

**A delta is "the rules and feeds of today" against "the rules and feeds of that day".** The CVE,
NVD and CSAF feeds are read live, so a feed refresh appears as new findings exactly as it would in a
live scan. That is the point of a backtest — but it means a delta does not isolate a single rule edit
unless the feeds were unchanged between the two runs.

## Rule packs: handing the test over

A backtest is only convincing if someone else can reproduce it, and the result alone cannot answer
"would I get the same answer?" — that depends on the rules and feeds that were in use. So
`backtest --pack FILE` writes the result **with** them:

```console
network-scope backtest --days 90 --pack quarter.json
network-scope backtest --verify-pack quarter.json   # would re-running give the same answer?
```

The pack carries the provenance stamp the engine already puts on scans (probe database, CVE rules,
compliance data, KEV/EPSS, NVD, CSAF — each with its own digest and a combined one), the **rule
source itself** by digest and size (embedded at build time from `risk.rs`, so a rule edit is a
different pack even when the stamp happens to agree), and the backtest result. `--verify-pack`
compares the pack with the rules in use now and prints every difference — `tool`, `rules`,
`feeds`, `rules-source` — then says whether the backtest reproduces. A recipient needs nothing but
the file and this binary.

## Output

Text by default; `--format json` emits the `backtest` envelope (see
[JSON output](json-output.md)) with `scans`, `new`, `gone`, the per-rule `rules` table, the
`findings_now`/`findings_then` counts and `notes` naming what the run could not compare. The schema
is `docs/schema/backtest.v1.schema.json`; a pack is `docs/schema/rulepack.v1.schema.json`.
