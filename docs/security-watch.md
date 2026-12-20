# Weekly security watch (`osint security`)

OSINT OS checks itself every week for known vulnerabilities in what is actually installed and
ranks them by real-world risk. It is built from the tools and feeds Debian and Kali
administrators already rely on, plus the public exploitation signals used by vulnerability
management teams.

| Source | What it adds | How it is used |
|---|---|---|
| Debian security tracker, debsecan feed (`security-tracker.debian.org/tracker/debsecan/release/1/sid`) | every CVE per Debian package, the fixed version, urgency, remote or local | matched against `/var/lib/dpkg/status` (the same logic as `debsecan`) |
| APT indices on the system (`/var/lib/apt/lists`, signature-checked by apt) | the newest version Kali ships | "update now" vs "awaiting Kali" vs "no fix yet" |
| CISA Known Exploited Vulnerabilities (KEV) | exploited in the wild, ransomware use, CWE | priority P1 |
| FIRST EPSS | probability of exploitation in the next 30 days | priority P2 when >= 0.10 |
| CVE Program records (`cveawg.mitre.org`, incl. CISA ADP) | CVSS base score and CWE | opt-in (`--enrich`), at most 30 top findings |
| OSV (`api.osv.dev`) | advisories for the hash-locked Python environments of OSINT OS | listed as `PY` lines |

Priorities: **P1** known exploited (KEV); **P2** EPSS >= 10 % or CVSS >= 9.0; **P3** remote with
high urgency or CVSS >= 7.0; **P4** everything else (shown with `osint security --all`).

## Using it

```
osint security            # P1-P3 findings, what to do for each
osint security --all      # also P4
osint security --json     # machine-readable report
sudo systemctl start osint-secwatch.service   # refresh now (also runs after `osint update`)
osint update              # apply the fixes Kali already ships
```

A desktop notification appears at login when P1 or P2 findings exist.

## Schedule and sandbox

`osint-secwatch.timer`: weekly (persistent, so a VM that was off catches up) and 20 minutes after
boot, with a random delay of up to 2 hours, on **installed systems only** (a live session keeps
its RAM free; run it by hand there). It is skipped in the Tor network modes. `osint-secwatch.service` refreshes the APT indices as
root, then runs the scan as a throw-away `DynamicUser` with no capabilities, a read-only system,
a system-call filter and a 1 GiB memory cap. Results go to `/var/lib/osint-secwatch/`
(`report.json`, `report.txt`, plus `new_since_last` CVEs).

## Privacy and safety

* Only official HTTPS feeds are contacted, with a generic User-Agent. The debsecan, KEV and EPSS
  files are downloaded whole, so the list of vulnerable packages stays on the machine. Per-CVE
  queries are opt-in: `--enrich` (CVSS/CWE from cveawg.mitre.org for the top findings) and
  `--epss-api` (FIRST API when the bulk file is unreachable). OSV is asked only about the
  public, pinned versions of OSINT OS's own Python packages (`--no-osv` turns it off).
* In Tor and Tor-strict mode the watch does not run (no direct connections); `--force` overrides.
* Feeds are untrusted input: size-capped (64 MiB download, 128 MiB decompressed), parsed only
  as JSON, CSV or the debsecan text format, never executed, and sanitised before display.
* The watch never installs anything. Fixes are applied only by `osint update` (apt full-upgrade).

Release builds use the same data at build time: see `docs/security/release-gate.md`.
