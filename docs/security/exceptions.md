# Security exceptions (guidelines §7.5)

A blocking finding fails the build (`installer/ci/release-gate.py`, policy `docs/security/release-gate.md`; CI pip-audit/npm audit).
The only way around that gate is an entry in this table. Each entry needs:

- the advisory ID and the affected component and version,
- the reason (why it cannot be fixed now) and the compensating mitigation,
- an **expiry date**, at most 30 days ahead (14 days for KEV-listed items),
- **human approval**: the approver's name and date. Agents may propose entries but never approve them.

Every row must be mirrored in `installer/ci/grype.yaml` (`ignore:` with the same ID) and removed when it expires or the fix
ships. ⑩ re-checks this table at every release and in the daily-scan triage.

| ID | Component / version | Severity (KEV?) | Reason | Mitigation | Expiry | Approved by (human) | Date |
|---|---|---|---|---|---|---|---|
| firefox-esr: 103 CVEs fixed in 153.9.0esr-1 | firefox-esr 153.8.0esr-2 | High | Kali rolling still ships 153.8.0esr-2 (checked 2026-12-20) | VM isolation, hardened enterprise policy, release notes warning; rebuild as soon as Kali ships ≥ 153.9.0esr | CLOSED 2026-12-20: grype ignore rule removed; now reported as WAIT by the release gate (docs/security/release-gate.md) | the owner (decision card) | 2026-12-20 |
| CVE-2023-5217 (CISA KEV) reported for firefox-esr: false positive | firefox-esr 153.8.0esr-2 | KEV (gate BLOCK) | Debian builds firefox-esr against the system libvpx (Depends libvpx12 >= 1.16.0); the image ships libvpx12 1.17.0-1, which is fixed. The Debian tracker marks firefox-esr "vulnerable" only as a data leftover (its own note says it uses the system libvpx). Listed in installer/ci/kev-false-positives.txt for this exact version only | Exact CVE + package + version match in the gate; any other version re-blocks. **Not used since 1.0.1**: the image has 153.9.0esr-1 (2026-12-29). The line stays in the list until it ends or the owner takes it out | 2027-01-20 | the owner (decision card) | 2026-12-21 |
| CVE-2023-5217 (CISA KEV) reported for the next firefox-esr: false positive | firefox-esr 153.9.0esr-1 | KEV (gate BLOCK) | Same as the row above, checked in the file itself: `libxul.so` needs `libvpx.so.12`, and the image ships libvpx12 1.17.0-1, which is fixed | Exact CVE + package + version match in the gate; any other version re-blocks | 2027-01-11 | the owner (decision card) | 2026-12-28 |

Resolved by removal (2026-12-20): **GO-2026-6888 (Critical, CISA KEV)**, `github.com/andybalholm/brotli` v1.2.0
(fixed in 1.2.7) embedded in Kali's `subfinder` 2.17.0-0kali1 and `dnsx` 1.3.1-0kali1. Both tools decompress untrusted
HTTP responses, so they are no longer in the image (`os/kali-config/variant-osint/package-lists/osint.list.chroot`);
re-add them when Kali rebuilds with a fixed brotli. The `infra.subfinder` module reports "missing subfinder" meanwhile.

Resolved without exception: **CVE-2026-3909 (KEV) webkit2gtk** — the same decision approved a 14-day exception, but Kali
shipped libwebkit2gtk-4.1-0 2.54.4-1 by 2026-12-20, so the fix is taken by rebuilding (rc3) instead.

Noted 2026-12-29, no exception needed (the gate reports WAIT): **CVE-2026-151084**, `libimage-exiftool-perl` 13.55+dfsg-1.
Fixed in Debian 13.68+dfsg-1, not in Kali yet. It runs code from metadata when tags are copied or the option Struct is used.
Our one call (`media.exif`) does neither, and `test_exiftool_only_reads` fails when that changes. What is new in 1.6.0: with "AI
may open web pages" a hostile site can choose the file that exiftool reads (`docs/security/deps.lock.md`, "Text extraction"). It runs
in bubblewrap without a network or a home. Take 13.68 as soon as Kali has it.

Proposed by ⑩ on 2026-12-09 and **awaiting human decision**. These are not active and must not be copied into `grype.yaml`
until approved:

| ID | Component / version | Severity (KEV?) | Reason | Proposed mitigation | Proposed expiry |
|---|---|---|---|---|---|
| Plain-text AI CLI credentials (review L-4) | Claude Code / Codex in `/var/lib/osint-ai` | Low (policy) | The CLIs have no libsecret backend | `osint-ai` home 0700, live system (ephemeral), spend limits recommended | 2027-03-09 |
| Unpinned Tor Browser download (review L-12) | torbrowser-launcher 0.3.9-2 | Low (policy) | The browser must track upstream releases | Upstream GPG verification by the launcher | CLOSED 2026-12-20: torbrowser-launcher removed from the image |
