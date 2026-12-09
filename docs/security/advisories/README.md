# Advisories and 1-day handling

This directory holds one file per advisory that affects (or might affect) OSINT OS: `docs/security/advisories/<ID>.md`,
where `<ID>` is a CVE, GHSA or OSV id. The process is defined in [guidelines §7](../../guidelines.md) ("취약점 관리"),
and the deadlines in §7.4.

## Sources that raise an advisory

| Source | Where | Owner |
|---|---|---|
| Daily scan (`.github/workflows/scan-daily.yml`): pip-audit over every lock, grype on the latest release SBOM | GitHub issue "Daily vulnerability scan: new findings" (label `security`) | ⑨ runs, ⑩ triages |
| CI on every PR (`ci.yml`: pip-audit, `npm audit`) | PR checks | author, ⑩ verifies |
| Release gate (`installer/ci/build-in-container.sh`: grype `--only-fixed --fail-on high`, debsecan) | `*.gate.txt`, `*.scan-summary.txt`, `*.debsecan.txt` release assets | ⑨, ⑩ |
| Manual cross-check of the image package list (Debian tracker + CISA KEV + EPSS) | [../os-package-cves.md](../os-package-cves.md) | ⑩ |
| Private reports | `SECURITY.md` (GitHub private vulnerability reporting) | ⑩ |

## Procedure (guidelines §7.3)

1. **Identify**: match the advisory against `docs/security/deps.lock.md` (exact versions) and the image manifest (`*.packages`).
2. **Verify** the impact (is the vulnerable code path used, and under which configuration?) and record the result in
   `<ID>.md` using the template below.
   Prioritise by CVSS **plus CISA KEV (exploited in the wild) plus EPSS**.
3. **Patch**: bump the pin (regenerate the hash lock with `installer/update-locks.sh`, then update `tools.lock.json`), or rebuild
   the image when Kali ships the fix. If that is not possible, apply a mitigation (disable or reconfigure) or drop the tool. If a release
   has to ship before the fix, add a time-boxed, human-approved entry to [../exceptions.md](../exceptions.md).
4. **Regression check**: tests pass, and a re-scan (pip-audit / npm audit / grype) shows the advisory resolved.
5. **Announce**: release notes or a GitHub Security Advisory with the ID, impact and action taken. Update `deps.lock.md`
   ("last checked" date and status).

Deadlines (§7.4): **KEV or Critical: 48 h**, High: 7 days, Medium: next regular release, Low: backlog.

## Template: `<ID>.md`

```markdown
# <ID>: <component> <affected versions>

- Published: YYYY-MM-DD · Seen by us: YYYY-MM-DD · Source: OSV / GHSA / Debian tracker / KEV
- Severity: CVSS x.y (vector) · KEV: yes/no (date added) · EPSS: 0.xxx (pct)
- Affected component in OSINT OS: <lock / package / tool>, version <v>, shipped in <release(s)>

## Impact assessment
Is the vulnerable code reachable in OSINT OS? Under which configuration? Who is the attacker (hostile collected data,
local user, network)?

## Action
Upgrade to <v> (commit / PR) | mitigation <...> | exception (link to exceptions.md row) | not affected (reason)

## Verification
Tests and re-scan output, date.

## Announcement
Release notes / GHSA link.
```

## Open items as of 2026-12-09

No advisory files have been created yet. The items that need one are listed in [../review-v0.1.md](../review-v0.1.md) H-2
(CVE-2026-3909, webkit2gtk, KEV) and H-3 (firefox-esr 153.9.0esr fixes). Their owners (⑨) should open
`CVE-2026-3909.md` when Kali ships the fix or an exception is approved.
