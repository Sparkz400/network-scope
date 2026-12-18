// SPDX-FileCopyrightText: Copyright the Network Scope contributors
// SPDX-License-Identifier: MIT
//! The `--help` text. A new command gets a line here (the test in `ui/mod.rs` checks that every
//! registered command is mentioned). The help of one command ([`command`]: `CMD --help`,
//! `help CMD`) is cut out of the same text, so only the [`EXAMPLES`] are written separately.
pub(super) const HELP: &str = r#"Network Scope — portable Rust network inventory

network-scope                         Desktop GUI
network-scope --version               Print the version
network-scope scan TARGETS [options]  Active scan, saved to SQLite
network-scope listen --interface ID [--seconds 60]  Passive capture only
network-scope dcp --interface ID --source-mac MAC  Read-only DCP Identify
network-scope interfaces              List capture interfaces
network-scope history [--db FILE]      List saved scans as JSON
network-scope history prune [--keep N] [--older-than 30d|DATE] [--dry-run]   Delete old saved scans (keep the newest N per
                                      target set and/or drop older ones; the newest completed scan always stays)
network-scope search QUERY [--top N] [--format text|json]   Where an address, MAC, name, vendor or finding id appeared in the saved scans
network-scope wol MAC [--broadcast IPV4] [--dry-run]   Wake-on-LAN: one magic packet to the broadcast address (only on request)
network-scope diff OLD_ID NEW_ID [--format lines|json|text] [--ignore KEY,KEY] [--db FILE]
        [--fail-on-findings [--min-severity low]]
        --ot                                    Compare the OT identity of the devices instead:
                                                what the read-only probes reported changed, and
                                                what that does and does not prove
network-scope changes [--since last|7d|2026-11-01] [--format text|json]   New, gone and changed devices, new and resolved risks
network-scope baseline approve [SCAN_ID]       Approve the devices of a completed scan as the expected devices
network-scope baseline set DEVICE [--owner TEXT] [--tag a,b] [--untag a,b]
        [--criticality low|medium|high|critical|none] [--expected yes|no]   Describe one device
network-scope baseline show [--format text|json]   Expected devices, owners, tags, criticality
network-scope baseline enable                  Start alerting on unknown devices (baseline from an import)
network-scope baseline remove DEVICE | clear   Drop one device, or the whole baseline (alerting off)
network-scope export ID --format json|csv|html|nmap|md|jsonl|cyclonedx|compliance-iec62443|compliance-nis2|compliance-cis[-csv] [--baseline ID] [--output FILE]
network-scope export ID --format cyclonedx --push URL --token-env VAR [--dt-project NAME] [--dt-version V]   Upload to Dependency-Track
network-scope export ID --format netbox|netbox-devices|snipeit|splunk|elastic|servicenow [--output FILE]
        [--push URL --token-env VAR] [--netbox-site S --netbox-role R --netbox-device-type T] [--index NAME]
network-scope report ID [--baseline ID] [--output FILE]   HTML report with charts and map
network-scope import FILE.xml                  Import an nmap XML scan into the inventory
network-scope import csv|isc-dhcp|dnsmasq|windows-dhcp|ad-csv|ad-ldif|netbox FILE...  [--format json]
                                               Known devices from a list (offline file); never a scan
network-scope findings ID [--min-severity low] [--sort exploited|severity] [--fail-on-findings]
                                               Weak TLS/SSH, risky services, CVE hints
network-scope findings ID --top N [--format text|json]   Risk scores and the "fix these first" list
network-scope feeds import [--kev FILE] [--epss FILE]   Offline CISA KEV and EPSS data for findings
network-scope feeds import nvd FILE...   Offline NVD CVE JSON 2.0 feed files (unzip .gz first) for CVE findings
network-scope feeds import csaf FILE|DIR...   Offline CISA ICS advisories (CSAF 2.0) matched against OT firmware
network-scope feeds import sbom FILE|DIR... [--sbom-vendor V] [--sbom-product P] [--sbom-version X]
                                               Firmware SBOMs (CycloneDX or SPDX JSON) for the CycloneDX export
network-scope feeds import vex FILE|DIR...       Vendor VEX statements (CSAF 2.0 or CycloneDX) that mark findings as not affected, fixed, ...
network-scope feeds status                     What the feeds cache holds
network-scope monitor TARGETS [scan options] --interval 300 [--cycles N] [--learn] [--keep N]
        [--dhcp-allow IP,IP] [--dhcp-discover] [--report-missing] [--min-severity low]
        [--interface ID --listen-seconds 30] [--alerts FILE]   Repeat scans and alert on changes
        [--webhook http(s)://URL,...] [--syslog [udp://|tcp://]HOST[:PORT],...]
        [--webhook-env NAME (webhook URL from that environment variable)]
        [--alert-timeout 5] [--no-dedup] [--renotify-hours 24]
        [--on-alert SCRIPT.rhai|library:NAME [--on-alert-dir DIR]]   Run a script for every alert
network-scope alerts [--db FILE]               Alerts raised by monitor runs
network-scope scripts PATH                     Check Rhai scripts (use --script PATH with scan)
network-scope service install TARGETS [monitor options] [--service-name NAME] [--db FILE] [--dry-run]
network-scope service uninstall [--service-name NAME]   Windows service for monitor (run as administrator)
network-scope mcp [--db FILE] [--no-scan]       MCP server on stdin/stdout for AI assistants (read-only queries, Safe Mode scan)
network-scope scripts list|show NAME           The built-in script library (--script library:NAME)
network-scope ot-listen --interface ID --seconds N | --pcap FILE [--progress] [--no-reassembly]
                                               Passive OT asset discovery
network-scope ot-learn --pcap FILE | --interface ID --seconds N [--model FILE] [--no-reassembly]
                                               Learn normal industrial traffic: who talks to each device, with
                                               which functions, how often and when (saved as a model file)
network-scope ot-listen --pcap FILE | --interface ID --model FILE [--maintenance "Sat 02:00-06:00"]
        [--format json|text] [--fail-on-findings]   Report what the model has not seen: a new station, a first
                                               write, a Stop outside the window (receive-only)
network-scope ot-assets ID [--format json|csv]  OT asset inventory from a passive capture
network-scope ot-read TARGET [--read holding|input|coils|discrete] [--start N] [--count N] [--unit N]
                                               Read-only Modbus/TCP register or coil window (port 502);
                                               one read from the allow-list, never a write
network-scope devices ID [--format json|csv]   One record per device (active + passive merged)
network-scope devices --history MAC|IP [--format text|json]   Timeline of one device across saved scans
network-scope topology ID [--format ascii|dot] Network path map from traceroute data
network-scope trace TARGET [--max-hops 20] [--timeout 1000] [--fast --trace-method udp|tcp --trace-port N]
network-scope probes [--probes FILE]           List the TCP and UDP probe database
network-scope probes validate FILE             Load a probe file like a scan would, then lint it
network-scope emit [--sensor lab|span] [--family suricata,zeek,sigma,kql] [--probes FILE]
                                               Detection pack for what this scanner can send (no traffic;
                                               rules for a named sensor profile, plus what it cannot see)
network-scope vault seal FILE... --output FILE --engagement NAME [--tier 0|1|2|3]
network-scope vault open FILE --output DIR      Open a container (passphrase from the environment)
network-scope vault verify FILE                 Check every chunk without writing anything
network-scope vault info FILE                   Header only: tier, dates, digest (no passphrase)
network-scope vault shred FILE                  Overwrite once and remove, with a receipt
network-scope vault audit [SCAN]                What an adversary would do with this engagement
                                                (ranked: tier0, OT, credential capture, remote access)
network-scope auth-check --target HOST[:389] --user USER --password-env VAR --lockout-threshold N
                                               One LDAP bind, after a lockout preflight (never on argv)
network-scope auth-check --protocol smb --target HOST[:445] --user USER --password-env VAR
                                               The same check as an SMB NTLMv2 login
network-scope auth-check --target HOST[:389] --creds FILE --spray --lockout-threshold N
                                               Try a credential list under the recorded lockout plan
network-scope route parse SOCKS5://HOST:PORT[,SOCKS5://...]  Validate a pivot route (no traffic)
network-scope route check SOCKS5://HOST:PORT --target HOST:PORT
                                               Dial the whole chain and report the round trip
network-scope web mutate URL [--cleanup always|on-failure|never] [--dry-run]
                                               Write a marker beside the path, read it back, delete it (needs lab/yolo)
network-scope web discover URL [--pages N] [--max-probes N] [--no-probes] [--format json]
                                               Header, reflection, redirect and method observations (each with what it does not prove)
network-scope web crawl URL [--pages N] [--depth N] [--delay MS] [--no-robots] [--format json]
                                               Scope-limited crawl of one origin (robots.txt respected)
network-scope web get URL [--insecure] [--no-follow] [--max-body N]
                                               One HTTP/1.1 fetch (redirects stay on the same host)
network-scope vault rotate --vault FILE
                                               Re-seal an engagement under a new passphrase (both from env vars)
network-scope vault close DIR --vault FILE [--engagement NAME] [--tier N] [--keep-plaintext]
                                               Seal every file the engagement left outside its container, then
                                               shred the plaintext; exit 1 while any plaintext remains
network-scope module run DIR [--format json]
                                               Run a sandboxed WASM module (manifest + code) under the policy
network-scope module check DIR
                                               Validate a module's manifest and compilation without running it
network-scope backtest [--db FILE] [--days N] [--keep N] [--format json]
                     [--pack FILE] [--verify-pack FILE]
    Re-runs today's detection rules over the scans already in the inventory and reports the
    difference: findings they would add, and stored findings they no longer raise. --days
    (default 30) is the window, --keep (default 500) the most scans to examine. --pack writes the
    result with the rules and feeds that produced it; --verify-pack checks a pack against the rules
    in use now and names every difference.
network-scope host inventory [--format json]
                                               Read-only telemetry for this machine (sockets, accounts, autoruns)
network-scope kerberos asrep --kdc HOST[:88] --realm REALM --users a,b | --user-file FILE
                                               Which principals the KDC answers without pre-auth (no hash kept)
network-scope kerberos asrep ... --capture-hashes --vault FILE [--engagement NAME]
                                               Opt in: seal the AS-REP blobs into an encrypted vault (D6)
network-scope kerberos directory --ldap HOST[:389] --base dc=corp,dc=local [--user U --password-env VAR]
                                               AS-REP-roastable and Kerberoastable accounts from the directory
network-scope kerberos adcs --ldap HOST[:389] --domain corp.local [--user U --password-env VAR]
                                               Certificate templates that grant a domain login (ESC1-ESC3)
network-scope graph [SCAN] [--from NODE] [--to tier0|ot|data|remote|management] [--format dot|json]
                                               Attack graph of a stored scan; a path is a list of potential moves
network-scope graph [SCAN] --base OLD_ID [--format json]
                                               What the graph gained since an older scan: nodes, edges and new
                                               paths to a tier-0 authority, and what went away
network-scope graph [SCAN] --zones FILE        Mark the edges that cross a zone boundary and report the
                                               crossings the segmentation model declares no conduit for
network-scope oob listen [--bind IP] [--port N] [--dns-port N] [--seconds N] [--token T]
                                               Out-of-band listener: records callbacks carrying the token
network-scope oob url --payload ID [--bind IP] [--port N] [--token T]
                                               The callback URL to inject for one payload; a hit that
                                               names the payload ties the callback to that probe
network-scope probes lint [FILE]               Safety lint (OT/printer ports, write-like payloads, size,
                                               regex shape); default: the built-in data/probes.json
network-scope policy list                      Every technique id, category, hazard class and who sends it
network-scope policy show [--policy P] [--max-hazard H] [--only ID,..] [--skip ID,..]
                                               What a run with these dials would allow, and the reason for each refusal
network-scope fingerprints export-unknown [SCAN_ID] [--output FILE]
                                               Banners nothing identified, from the local store, as JSON
                                               to review and redact (never uploaded)
network-scope research query "SELECT ..." [--top N] [--format json|csv|tsv]   Read-only SQL on the research tables
network-scope research schema | rebuild        Document the tables; fill them for scans saved before they existed
network-scope research export csv|ndjson|parquet --output DIR   One file per table (DuckDB/pandas layout)
network-scope research export stix|ocsf [SCAN_ID] [--output FILE]   STIX 2.1 bundle or OCSF events of one scan
network-scope research groups [--top N] [--format text|json]   Devices that share a key, a TLS/SSH stack,
                                               web interface or OT firmware, across scans and sites
network-scope fingerprints groups [SCAN_ID]    The unidentified banners, grouped by similarity (the workbench queue)
network-scope fingerprints compare GROUP [SCAN_ID]   One group side by side: what differs between firmware versions
network-scope fingerprints draft GROUP [SCAN_ID] [--output FILE]   A draft probes.json rule (passes probes lint)
                                               and the pull request checklist
network-scope fingerprints favicon FILE        Shodan-compatible favicon hash of a local file (nothing is fetched)
network-scope segmentation check --zones FILE --from ZONE [SCAN_ID] [--format text|json] [--fail-on-findings]
                                               Paths from the scan's zone that the declared IEC 62443 zones and
                                               conduits do not allow (reads a stored scan, sends nothing)
network-scope update check                     Ask GitHub for the latest release (one HTTPS request); prints
                                               the release page and how to verify a download; never downloads
network-scope completions powershell|bash|zsh|fish   Print a shell completion script

One command: network-scope COMMAND --help (or: network-scope help COMMAND)

Scan options:
  --preset quick|office|plant|full  Named settings bundle (explicit options still win): quick = the
                  Safe Mode default, office = + service/OS/MAC identification, full = Safe Mode off with
                  everything on (scope guard and back-off still apply); plant is passive: use ot-listen
  --targets-file FILE  scan: targets from a list file (one per line, # comments); adds to TARGETS
  --randomize     scan: probe the addresses in random order (up to 1,048,576 addresses)
  --ports 80,443,502,102,4840,44818 --workers 1024 --timeout 2000
  --top-ports N   Add the N most common TCP ports (1-100); also usable as top:N in --ports
  --retries 1     Extra attempts for unanswered ports (timeout doubles each time)
  --rate PPS      Cap probe rate outside Safe Mode (0 = unlimited)
  --parallel 64   Concurrent port probes per host outside Safe Mode
  --tcp-only --arp --ot --dns --tui --format json|csv|html|nmap|md|jsonl|cyclonedx --output FILE
  --services      Identify services: banners, HTTP, TLS (certificate, versions, ciphers), SMB, RDP, databases...
  --udp           Probe UDP: DNS, DHCP, NTP, NetBIOS, SNMP (community "public"), SSDP, mDNS
  --udp-ports 53,123,161   Replace the default UDP port list (OT and printer ports are skipped)
  --os            OS family, manufacturer (IEEE OUI) and device type guess
  --deep          Same as --services --udp --os
  --trace         Record the router path to each responding host (--max-hops 20)
  --trace-method icmp|tcp|udp  Traceroute method (implies --trace; tcp/udp only with --fast)
  --trace-port N  TCP traceroute port (default: first open port; never OT or printer ports)
  --probes FILE   Extra service probes (TCP and UDP), merged over data/probes.json by name
  --protocols LIST  Run the service detectors for these protocols only (e.g. http,tls,smb; the
                  default runs every detector). The filter matches a detector's name or its stem,
                  so http selects http-get; it never turns an identified service into silence, it
                  only stops the further probes. It also reaches the scan extras that name a
                  detector (jarm, favicon, dns, script, snmp, ot-identify), and the dry run plans
                  exactly what the run would send. `--skip` is what switches a technique off.
  --cves FILE     Extra CVE/CPE rules, merged over data/cves.json by id; any command
  --feeds FILE    KEV/EPSS cache (default: feeds.json next to the user cves.json); any command
  --nvd FILE      NVD cache (default: nvd.json next to feeds.json); any command
  --csaf FILE     CSAF advisory cache (default: csaf.json next to feeds.json); any command
  --script PATH   Rhai script (or folder of .rhai files) run against every host
  --db FILE       Defaults to LOCALAPPDATA/NetworkScope/inventory.sqlite
  --fast          Disable conservative rate limits (read-only OT still applies)
  --syn           SYN via Npcap, IPv4 and IPv6 (routed targets via the gateway MAC); else TCP connect
  --adaptive-syn  RTT-based SYN reply windows and congestion window (with --syn --fast)
  --no-adaptive-tcp  By default a host without a ping RTT (drops ping, or --tcp-only) gets a connect
                  timeout from its measured connect RTT (shortens waits only); this turns it off
  --jarm          JARM-style TLS fingerprint (10 hellos per TLS port; with --services --fast)
  --snmp-community STRING  Read responding hosts over SNMP v2c (sysDescr, interfaces, LLDP neighbours) with
                  this community; read-only (Get/GetNext/GetBulk), never guessed; allowed in Safe Mode
  --snmp-community-env NAME  Like --snmp-community, but the community is read from the environment
                  variable NAME; only the name is saved with the scan (scheduled scans, services, replay)
  --snmp-version 2c|1  Version for --snmp-community and --snmp-community-env (default 2c)
  --snmp-v3 USER[:AUTH:AUTH_ENV[:PRIV:PRIV_ENV]]  SNMPv3: AUTH is sha, sha256 or md5 (weak), PRIV is aes
                  or des (weak); the *_ENV parts are names of environment variables that hold the
                  passphrases (min. 8 characters); only the names are saved with the scan
  --ipv6-discover Find hosts on the local link over IPv6 (scan, monitor): one ICMPv6 echo to ff02::1 per
                  interface (--interface picks one by index or name), then the OS neighbour cache;
                  joined to scanned hosts by MAC. One datagram per interface, also in Safe Mode
  --favicon       one GET /favicon.ico per web port, hashed (Shodan-compatible) into http.PORT.favicon_mmh3
                  (with --services --fast; not on hosts the scan found industrial)
  --dry-run       scan, monitor, trace, dcp, wol: print per host which packet types would be sent
                  (ports, UDP probe names, TLS/SMB, OT requests with function codes, ...) and send nothing;
                  history prune: say how many scans would be deleted and delete nothing;
                  service install: print the service command line and install nothing;
                  vault close: list what would be sealed and shred nothing; web mutate: print the
                  exact PUT/GET/DELETE plan and send nothing. Any other command refuses the flag.
  --record FILE.pcapng  scan: keep the payloads the scan sent and received (OT requests and replies, service
                  probes, HTTP) as pcapng. An application-level record, not a wire capture
  --record-wire   with --record: capture the real frames of the scan instead (Npcap/libpcap; --interface, or the
                  loopback interface for loopback targets); falls back to the application-level record
  --replay-check ID  scan: run stored scan ID again with its own targets and settings and compare the result
                  and the version/rules stamp (--fail-on-findings: exit 3 when it is not reproduced)
  --incremental   scan, monitor: a repeat scan of the same targets: known open ports plus a sample are probed again,
                  unchanged services keep their identification (marked as carried over); needs an earlier scan
  --full-every N  monitor with --incremental: every Nth cycle is a full scan (default 10, 0 never)
  --keep N        monitor: keep only the newest N scans of these targets in the inventory (default: all; a monitor
                  saves one scan per cycle);
                  history prune: keep the newest N scans of every target set
  --older-than T  history prune: delete scans older than a window (30d, 12w) or from before a UTC date
  --early-stop    Stop probing a host's remaining ports once its device class is certain (e.g. two print
                  ports open); such a host is marked as not fully checked. Off by default
  --no-report     scan: save the scan and print no report (for very large scans; read it with export ID)
  --stream        scan: print each result as a JSON line the moment it is found (host-up, port-open,
                  host-done); the report then goes to --output only, not stdout
  --sent-log      scan, trace, dcp, ot-read, wol, auth-check, web, kerberos: print the packets
                  actually sent, by kind and detail (stderr; the web/auth commands print it with
                  their report)
  --no-backoff    Turn off the automatic back-off (per-device-type parallel limits and slowing or
                  pausing a host that resets connections; on by default, it only ever slows down)
  --arp-sweep     Fast ARP sweep through the capture interface (with --fast; needs Npcap)
  --interface ID --source-ip IPV4 --source-mac MAC  Required for SYN, ARP sweep, TCP trace
                  scan: --interface A,B --source-ip X,Y --source-mac M1,M2 uses several interfaces (paired by position)
  --unit 1 --rack 0 --slot 2   Modbus unit and S7 addressing
  --sensor lab|span  emit: the deployment the pack is compiled for (lab sees everything; span is a mirror
                  with TLS left encrypted)
  --family suricata,zeek,sigma,kql  emit: which families to render (default: the profile's)
  --verify-capture FILE  emit: check the rules against a recorded scan (--record-wire); needs Suricata,
                  and without it the pack stays unverified rather than claiming a check
  --suricata PATH  emit: the Suricata binary to verify with (default: suricata on PATH)
  --tier 0|1|2|3  vault seal: 0 full, 1 text with MACs redacted (binaries refused), 2 metadata and
                  hashes only, 3 hashes only without names
  --engagement NAME  vault seal: the engagement this container belongs to
  --route SPEC  route: the route to parse or check (or give it as the positional argument)
  --target HOST:PORT  route check: what the chain should reach; auth-check: the server (port defaults
                  to 389 for LDAP and 445 for SMB)
  --insecure  web get: skip certificate verification (an internal self-signed host)
  --no-follow  web get: do not follow redirects
  --pages N  web crawl: the most pages fetched (default 200)
  --depth N  web crawl: how many links away from the start to follow (default 3)
  --cleanup MODE  web mutate: always (standard/lab default), on-failure, or never (yolo)
  --max-probes N  web discover: the most probe requests spent (default 60)
  --no-probes  web discover: header checks only, no reflection/redirect/OPTIONS probes
  --no-robots  web crawl: ignore robots.txt (rarely right; it is how scanners get blocked)
  --max-body N  web get: the largest body kept in bytes (default 2000000)
  --capture-hashes  kerberos asrep: keep the AS-REP blob when one comes back (requires --vault)
  --vault FILE  kerberos asrep: the encrypted container a capture is sealed into
  --engagement NAME  kerberos asrep: the engagement name written into the vault manifest
  --kdc HOST[:88]  kerberos asrep: the domain controller's address (an IP, not a name)
  --realm REALM  kerberos asrep: the Kerberos realm (CORP.LOCAL)
  --ldap HOST[:389]  kerberos directory: the directory server
  --base DN  kerberos directory: the search base (dc=corp,dc=local)
  --domain NAME  kerberos adcs: the AD domain, whose template path is derived (corp.local)
  --users a,b  kerberos asrep: the principals to ask about
  --user-file FILE  kerberos asrep: one principal per line (`#` comments) instead of --users
  --from NODE  graph: a node id from the report (host:10.0.0.5); needs --to
  --to KIND  graph: tier0, ot, data, remote or management (default tier0)
  --bind IP  oob listen: the address to bind (default 127.0.0.1; anything else needs the flag below)
  --allow-non-loopback  oob listen: bind an address the network can reach
  --dns-port N  oob listen: also listen for DNS callbacks (NXDOMAIN answers)
  --seconds N  oob listen: how long to listen (default 30, at most 3600)
  --token T  oob listen: use a fixed token instead of a generated one (8-64 letters or digits)
  --max-hits N  oob listen: stop growing the report after N callbacks (default 50)
  --protocol ldap|smb  auth-check: how to authenticate (default ldap); smb is an NTLMv2 session setup
  --user USER  auth-check: the account to try (DOMAIN\\user is accepted)
  --creds FILE  auth-check: read user:password lines from FILE instead of --user
  --password-env VAR  auth-check: the variable holding the password (default NETWORK_SCOPE_PASSWORD)
  --lockout-threshold N  auth-check: failed attempts that lock an account (0 = lockout disabled);
                  without it the check is refused, because spraying blind is how domains lock out
  --lockout-window MIN  auth-check: the window the threshold is counted over, when known
  --attempts N  auth-check: attempts allowed per account (default 1; still capped one below the threshold)
  --spray  auth-check: try every credential in --creds, stopping at the first success
  --spray-all  auth-check: keep going after a success (each account still capped by the plan)
  --passphrase-env VAR  vault: the variable holding the passphrase (default NETWORK_SCOPE_PASSPHRASE);
                  never on the command line, so it stays out of shell history and the process list
  --read holding|input|coils|discrete  ot-read: which Modbus table to read (default holding)
  --start N       ot-read: first register or coil address (default 0)
  --count N       ot-read: how many items (default 8 registers or 16 coils; the protocol caps it)
  --melsec-port PORT  With --ot: MELSEC MC protocol CPU model read on this TCP port (in --ports; never a default)
  --dnp3-address N [--dnp3-master M]  With --ot: DNP3 read of class 0 from outstation N on tcp/20000 (in --ports);
                  never a broadcast or reserved address
  --json-schema v1  JSON output version (default and only version for now); any command
  --scope CIDR[,CIDR]  Declared scope (also --scope-file FILE; default scope.txt in the config folder)
  --yes-public    Allow public (non-private) addresses; without it scan/monitor/trace ask on a
                  terminal and otherwise refuse with exit status 2
  --allow-out-of-scope  Allow addresses outside the declared scope (covers public ones too)
  --policy strict|standard|lab|yolo  What a run may do (default standard: observe and elicit). strict
                  forces Safe Mode; lab and yolo allow mutation. Nothing is silently dropped: a
                  refused technique is reported with the flag that would enable it
  --profile fast|audit|sneaky|ctf|ot-safe  Timing and safety posture: fast lifts Safe Mode; audit keeps it
                  with a 100 packets/s cap; sneaky sends one probe per host at a time with no
                  retries; ctf is maximum rate for a lab you own; ot-safe forces Safe Mode and adds --ot
  --max-hazard HAZARD  Set the ceiling regardless of --policy: observe, elicit, traverse, mutate or
                  ot-read (ot-read is read-only and ranks with observe)
  --only ID[,ID...]  Run only these techniques (see `policy list` for the ids). Enforced at the
                  permit mint, so a filtered detector sends nothing even through a fallback path
  --skip ID[,ID...]  Never run these techniques; a technique in both --only and --skip is refused.
                  Also enforced at the permit mint, including for explicit commands (`wol --skip wol`)
  --credentials / --no-credentials  Allow or forbid credentialed techniques (ldap-bind, smb-login,
                  kerberos-as, snmp). `--no-credentials` refuses them before the first packet
  --oob / --no-oob  Allow or forbid the out-of-band listener; `oob listen` refuses without it
  --cleanup always|on-failure|never  Clean-up policy for a mutating action (default always)
  --quiet         No progress messages on stderr (errors still print); any command
  --fail-on-findings  findings/diff only: exit 3 when a finding (diff: a new one) is at or
                  above --min-severity (default info); otherwise the exit status is unchanged

Exit status: 0 success, 1 error (arguments, I/O, database), 2 partial result (scan or
capture stopped early, results saved; or the scope guard refused to start, nothing sent),
3 findings found (only with --fail-on-findings).

Safe Mode is on by default: 8 hosts max, >=100 ms between probes, no SYN, no ARP
sweep, ICMP traceroute only. --fast lifts it.
Targets are streamed: ranges up to 16,777,216 addresses (/8) are accepted; above
65,536 only responding hosts are kept in memory and saved.
Read-only traffic can still affect fragile equipment; passive listen sends none.
OT queries run only on their standard open ports; BACnet uses unicast UDP Who-Is.
Npcap is optional for TCP connect; capture/DCP/SYN require its driver and access.
TUI: Space pause/resume, Q/Esc stop and save a partial scan, Up/Down select,
Enter host details (Enter/Backspace back), S change sort. No scan starts by itself.
"#;

/// Two or three examples for the common commands, shown by [`command`]. A test checks that
/// every option in them is a declared one.
const EXAMPLES: &[(&str, &[&str])] = &[
    (
        "scan",
        &[
            "network-scope scan 192.168.1.0/24",
            "network-scope scan 192.168.1.0/24 --preset office --format html --output scan.html",
            "network-scope scan 192.168.1.10 --ports 22,80,443 --services --dry-run",
        ],
    ),
    (
        "monitor",
        &[
            "network-scope monitor 192.168.1.0/24 --interval 300",
            "network-scope monitor 192.168.1.0/24 --interval 900 --keep 100 --alerts alerts.jsonl",
        ],
    ),
    (
        "findings",
        &[
            "network-scope findings 12 --min-severity medium",
            "network-scope findings 12 --top 5",
            "network-scope findings 12 --fail-on-findings --min-severity high",
        ],
    ),
    (
        "diff",
        &[
            "network-scope diff 11 12",
            "network-scope diff 11 12 --format text",
            "network-scope diff 11 12 --fail-on-findings --min-severity high",
        ],
    ),
    (
        "export",
        &[
            "network-scope export 12 --format csv --output scan.csv",
            "network-scope export 12 --format html --baseline 11 --output report.html",
            "network-scope export 12 --format cyclonedx --output bom.json",
        ],
    ),
    (
        "history",
        &[
            "network-scope history",
            "network-scope history prune --keep 20 --dry-run",
            "network-scope history prune --older-than 90d",
        ],
    ),
    (
        "changes",
        &[
            "network-scope changes",
            "network-scope changes --since 7d",
            "network-scope changes --since 2026-11-01 --format json",
        ],
    ),
    (
        "listen",
        &[
            "network-scope listen --interface ID",
            "network-scope listen --interface ID --seconds 300",
        ],
    ),
    (
        "feeds",
        &[
            "network-scope feeds import --kev kev.json --epss epss.csv",
            "network-scope feeds import nvd nvdcve-2.0-2026.json",
            "network-scope feeds status",
        ],
    ),
    (
        "devices",
        &[
            "network-scope devices 12",
            "network-scope devices 12 --format csv --output devices.csv",
            "network-scope devices --history 192.168.1.20",
        ],
    ),
    (
        "search",
        &[
            "network-scope search 192.168.1.20",
            "network-scope search printer --top 10",
            "network-scope search telnet-open --format json",
        ],
    ),
    (
        "trace",
        &[
            "network-scope trace 192.168.1.1",
            "network-scope trace 10.20.0.1 --max-hops 10 --dry-run",
        ],
    ),
];

/// The option names (`--name` without the dashes) in a piece of help text.
fn option_names(text: &str) -> Vec<&str> {
    text.split("--")
        .skip(1)
        .map(|rest| {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .unwrap_or(rest.len());
            &rest[..end]
        })
        .filter(|name| !name.is_empty())
        .collect()
}

/// Whether a line of an option description says the option is for `command`: the command word
/// in the list in front of a colon (`scan, monitor: ...`, `history prune: ...`).
fn names_command(line: &str, command: &str) -> bool {
    // The list is everything before the FIRST colon, and the command must be one of its words.
    // Looking for later colons instead made `(host:10.0.0.5)` read as "this is for host".
    let Some((list, _)) = line.split_once(':') else {
        return false;
    };
    let list = list.to_ascii_lowercase();
    if !list
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || " ,/-".contains(c))
    {
        return false;
    }
    list.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .any(|word| word == command)
}

/// An option description that says per command what the option does (`scan, monitor: ...;`,
/// then `history prune: ...` on a line of its own): only what it says about `command`. Any
/// other description, and one that does not name the command, is returned whole.
fn own_clauses(block: &[&str], command: &str) -> String {
    // The text of a line: after the option and its gap on the first line, else after the indent.
    let text = |i: usize| {
        let line = block[i].trim_start();
        if i == 0 {
            line.split_once("  ")
                .map_or("", |(_, text)| text.trim_start())
        } else {
            line
        }
    };
    let head = |i: usize| {
        text(i).split_once(": ").is_some_and(|(list, _)| {
            !list.is_empty() && (list.chars()).all(|c| c.is_ascii_lowercase() || " ,/-".contains(c))
        })
    };
    // Where each clause starts: the first line, and every later line with a command list.
    let starts: Vec<usize> = (0..block.len()).filter(|&i| i == 0 || head(i)).collect();
    let mine: Vec<usize> = (starts.iter().copied())
        .filter(|&i| names_command(text(i), command))
        .collect();
    if !head(0) || mine.is_empty() || mine.len() == starts.len() {
        return block.join("\n");
    }
    let option = &block[0][..block[0].len() - text(0).len()];
    let mut lines: Vec<String> = vec![];
    for &start in &mine {
        let end = (starts.iter().copied())
            .find(|&s| s > start)
            .unwrap_or(block.len());
        for (i, line) in block.iter().enumerate().take(end).skip(start) {
            lines.push(if lines.is_empty() {
                format!("{option}{}", text(i))
            } else {
                line.to_string()
            });
        }
    }
    if let Some(last) = lines.last_mut() {
        *last = last.trim_end_matches(';').to_string();
    }
    lines.join("\n")
}

/// The help of one command, cut out of [`HELP`]: its usage lines, the descriptions of the
/// options that apply to it and, for the common commands, examples. `None` when the text has
/// no usage line for `name`, which is the case exactly for an unknown command.
///
/// An option description applies when the command takes the scan options (its usage says
/// `options]`), when the usage names every option the description is about, when the
/// description names the command in front of a colon, or when it says "any command".
pub(super) fn command(name: &str) -> Option<String> {
    let (commands, rest) = HELP.split_once("\nScan options:\n")?;
    let (options, notes) = rest.split_once("\n\n")?;
    // Usage: the `network-scope NAME ...` lines, each with its indented continuation lines.
    let mut usage = vec![];
    let mut mine = false;
    for line in commands.lines() {
        if !line.starts_with(' ') {
            mine = line
                .strip_prefix("network-scope ")
                .is_some_and(|rest| rest.split_whitespace().next() == Some(name));
        }
        if mine {
            usage.push(line);
        }
    }
    if usage.is_empty() {
        return None;
    }
    let usage = usage.join("\n");
    let scans = usage.contains("options]");
    let named = option_names(&usage);
    // Option descriptions: a line indented by two spaces starts one, deeper lines continue it.
    let mut blocks: Vec<Vec<&str>> = vec![];
    for line in options.lines() {
        match blocks.last_mut() {
            Some(block) if line.starts_with("   ") => block.push(line),
            _ => blocks.push(vec![line]),
        }
    }
    let applies = |block: &Vec<&str>| {
        // What the description is about: the options before the gap that starts the text.
        let about = block[0].trim_start();
        let about = option_names(about.split_once("  ").map_or(about, |(spec, _)| spec));
        scans
            || about.iter().all(|o| named.contains(o))
            || block
                .iter()
                .any(|l| l.contains("any command") || names_command(l, name))
    };
    let mut out = format!("{usage}\n\nOptions:\n");
    for block in blocks.iter().filter(|b| applies(b)) {
        out.push_str(&own_clauses(block, name));
        out.push('\n');
    }
    if scans {
        // The two lines about Safe Mode: what a scan does unless `--fast` is given.
        let safe: Vec<&str> = notes
            .lines()
            .skip_while(|l| !l.starts_with("Safe Mode"))
            .take(2)
            .collect();
        out.push_str(&format!("\n{}\n", safe.join("\n")));
    }
    if let Some((_, examples)) = EXAMPLES.iter().find(|(command, _)| *command == name) {
        out.push_str("\nExamples:\n");
        for example in *examples {
            out.push_str(&format!("  {example}\n"));
        }
    }
    out.push_str("\nEvery command and option: network-scope --help");
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{args::options, commands};

    #[test]
    fn every_command_has_its_own_help() {
        for (name, _) in commands::COMMANDS {
            let text = command(name).unwrap_or_else(|| panic!("{name}"));
            assert!(
                text.starts_with(&format!("network-scope {name}")),
                "{name}: {text}"
            );
            assert!(text.len() < HELP.len(), "{name} is not the whole help");
            // The options of every command are in each one.
            assert!(text.contains("\n  --quiet "), "{name}");
            // Only this command's usage lines.
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("network-scope ") {
                    assert_eq!(rest.split_whitespace().next(), Some(*name), "{line}");
                }
            }
        }
        assert!(command("help").is_none() && command("no-such-command").is_none());
        // A prefix of a command word is not that command.
        assert!(command("ot").is_none() && command("scans").is_none());
    }

    #[test]
    fn a_command_lists_the_options_that_apply_to_it() {
        let has = |name: &str, option: &str| {
            command(name)
                .unwrap()
                .lines()
                .any(|l| l.starts_with(&format!("  --{option} ")))
        };
        // The scanning commands take every scan option, and say what Safe Mode is.
        for name in ["scan", "monitor", "service"] {
            for option in ["ports", "targets-file", "fast", "older-than", "quiet"] {
                assert!(has(name, option), "{name} --{option}");
            }
            assert!(
                command(name)
                    .unwrap()
                    .contains("\nSafe Mode is on by default")
            );
        }
        assert!(!command("scan").unwrap().contains("history prune ["));
        // Named in the usage line, or named by the description.
        for (name, option) in [
            ("history", "keep"),
            ("history", "older-than"),
            ("history", "db"),
            ("findings", "fail-on-findings"),
            ("diff", "fail-on-findings"),
            ("trace", "trace-method"),
            ("trace", "dry-run"),
            ("trace", "sent-log"),
            ("dcp", "sent-log"),
            ("wol", "dry-run"),
            ("export", "json-schema"),
        ] {
            assert!(has(name, option), "{name} --{option}");
        }
        // And not the rest.
        for (name, option) in [
            ("history", "ports"),
            ("findings", "keep"),
            ("export", "no-report"),
            ("report", "no-report"),
            ("interfaces", "interface"),
            ("trace", "trace"),
            ("alerts", "fast"),
        ] {
            assert!(!has(name, option), "{name} --{option}");
        }
        assert!(!command("history").unwrap().contains("Safe Mode"));
        // An option that does something else per command: each help says its own part only.
        let scan = command("scan").unwrap();
        assert!(scan.contains("  --dry-run       scan, monitor, trace, dcp, wol: print per host"));
        assert!(scan.contains("OT requests with function codes, ...) and send nothing\n"));
        assert!(!scan.contains("history prune: say") && !scan.contains("service install: print"));
        let history = command("history").unwrap();
        assert!(history.contains(
            "  --dry-run       history prune: say how many scans would be deleted and delete nothing\n"
        ));
        assert!(!history.contains("print per host") && !history.contains("service install"));
        assert!(history.contains("  --keep N        history prune: keep the newest N scans"));
        assert!(!history.contains("monitor: keep only"));
        let monitor = command("monitor").unwrap();
        assert!(monitor.contains("monitor: keep only") && !monitor.contains("history prune: keep"));
        // --dry-run does something else for these two, and their help says what.
        for (name, does) in [
            (
                "history",
                "history prune: say how many scans would be deleted",
            ),
            ("service", "service install: print the service command line"),
        ] {
            assert!(command(name).unwrap().contains(does), "{name}");
        }
    }

    #[test]
    fn examples_are_for_known_commands_and_use_declared_options() {
        for (name, examples) in EXAMPLES {
            assert!(commands::find(name).is_some(), "{name}");
            assert!((2..=3).contains(&examples.len()), "{name}");
            for example in *examples {
                let words: Vec<String> = example.split_whitespace().map(str::to_string).collect();
                assert_eq!(words[..2], ["network-scope", *name], "{example}");
                options(&words[2..]).unwrap_or_else(|e| panic!("{example}: {e}"));
                assert!(command(name).unwrap().contains(example), "{example}");
            }
        }
    }
}
