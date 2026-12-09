# Security exceptions (guidelines §7.5)

A fixable Critical/High finding fails the build (`installer/ci/build-in-container.sh` grype gate, CI pip-audit/npm audit).
The only way around that gate is an entry in this table. Each entry needs:

- the advisory ID and the affected component and version,
- the reason (why it cannot be fixed now) and the compensating mitigation,
- an **expiry date**, at most 30 days ahead (14 days for KEV-listed items),
- **human approval**: the approver's name and date. Agents may propose entries but never approve them.

Every row must be mirrored in `installer/ci/grype.yaml` (`ignore:` with the same ID) and removed when it expires or the fix
ships. ⑩ re-checks this table at every release and in the daily-scan triage.

| ID | Component / version | Severity (KEV?) | Reason | Mitigation | Expiry | Approved by (human) | Date |
|---|---|---|---|---|---|---|---|

_No approved exceptions as of 2026-12-09._

Proposed by ⑩ on 2026-12-09 and **awaiting human decision**. These are not active and must not be copied into `grype.yaml`
until approved:

| ID | Component / version | Severity (KEV?) | Reason | Proposed mitigation | Proposed expiry |
|---|---|---|---|---|---|
| CVE-2026-3909 (+260 CVEs fixed in 2.54.x) | webkit2gtk 2.52.6-1 | High (**KEV**) | Kali rolling has not shipped ≥ 2.54.0 yet | Studio renders only its own bundle (CSP `script-src 'self'`, navigation locked); no WebKit-based web browser shipped | 2026-12-23 |
| 103 CVEs fixed in 153.9.0esr-1 | firefox-esr 153.8.0esr-2 | High | Kali rolling lags Debian sid | Release notes warn; VM isolation; update as soon as Kali ships | 2026-12-23 |
| Plain-text AI CLI credentials (review L-4) | Claude Code / Codex in `/var/lib/osint-ai` | Low (policy) | The CLIs have no libsecret backend | `osint-ai` home 0700, live system (ephemeral), spend limits recommended | 2027-03-09 |
| Unpinned Tor Browser download (review L-12) | torbrowser-launcher 0.3.9-2 | Low (policy) | The browser must track upstream releases | Upstream GPG verification by the launcher | 2027-03-09 |
