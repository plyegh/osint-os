# Release vulnerability gate

Status: **approved by the owner (decision card "대기 항목 표시하고 릴리스"), 2026-12-20.**


## Why the old gate could never pass

The old gate (`grype --only-fixed --fail-on high`) failed on every finding that has a fixed
version in **Debian unstable**. Kali rolling follows Debian testing and rebuilds some packages
itself (kernel, browsers, Go tools), so the first CI release build (run 50568992337,
2026-12-20) stopped on ~4,600 Critical/High rows that no OSINT OS change can fix: kernel
7.2.15-1kali1 vs Debian 7.3.x, ffmpeg 9.0.2 vs 9.1, ImageMagick, Qt5, GStreamer, Go stdlib inside
Kali-built Go tools. One finding was different in kind: **GO-2026-6888 (CISA KEV)**, brotli
v1.2.0 inside Kali's `subfinder` and `dnsx`.

## The gate (installer/ci/release-gate.py)

Only Critical/High findings with a fixed version anywhere are considered.

| Verdict | Finding | What happens |
|---|---|---|
| **BLOCK** | listed in CISA KEV (any component) | release fails; remove or replace the component (subfinder/dnsx were removed for GO-2026-6888) |
| **BLOCK** | Debian package, and the Kali archive at build time already has a newer version | release fails; the image is stale, rebuild |
| **BLOCK** | component OSINT OS pins itself (`/opt/osint-os`, `/usr/share/osint-os`, `/usr/lib/osint-os`: Python wheels, npm locks) | release fails; bump the lock (`installer/update-locks.sh`) |
| WAIT | Debian package whose fix is only in Debian so far | listed under "awaiting Kali" in `*.gate.txt` (release asset); rebuild when Kali ships it |
| WAIT | library embedded in a Kali package (Go modules, bundled libs) | same |

Approved exceptions (`docs/security/exceptions.md`, mirrored in `installer/ci/grype.yaml`) are
applied by grype before the gate.

Every release carries `*.grype.json`, `*.scan-summary.txt`, `*.gate.txt` and `*.debsecan.txt`,
so the WAIT list is public. The daily scan (`scan-daily.yml`) re-runs the gate against the SBOM of the latest
published release; while none is published, against the one that the latest `build-iso` run left (artifact
`sbom-<architecture>`, 90 days). When a WAIT item becomes BLOCK (Kali shipped the fix), the issue it opens asks for
a rebuild. An SBOM that cannot be fetched is a finding; "there is none" is a warning in the run.

The hash locks have their own check, `installer/audit-locks.sh`: any advisory by package name fails; one that OSV has only
for the Git repository fails when there is a fixed release. The three npm locks: `npm audit`, High and Critical.

## Before the release build

A tag starts the build only when the workflow `ci` passed for the same commit (`installer/ci/ci-green.sh`). The draft
release needs both images, the update bundle for the previous release and the attestation.

## Not covered

grype has no Kali feed: Kali-only packages (not in Debian) are matched only by upstream
name/version data. Kali-built Go binaries are matched by their embedded module list.

## Build provenance while the repository is private

GitHub refuses artifact attestations for user-owned private repositories ("Feature not
available"), so `build-iso.yml` skips the attestation job while the repository is private and
the draft release carries SHA256SUMS / SHA512SUMS, SPDX + CycloneDX SBOMs and the scan reports
only. The job runs again automatically once the repository is public; the release notes say
which case applies.

## Gate rules (updated 2026-12-20 after the supply-chain review)

* KEV is checked first, on every grype match **including `ignoredMatches`**, whatever the
  severity or fix state: a known-exploited vulnerability always BLOCKs.
* Severity is the highest of `vulnerability.severity`, every `relatedVulnerabilities[].severity`
  and any CVSS base score (>= 9 Critical, >= 7 High), so Debian's "unassigned urgency" cannot
  hide a Critical NVD score.
* deb findings: Kali ships a version >= the fix -> BLOCK "rebuild picks up fix"; Kali newer but
  not the fixed version -> BLOCK (triage); not in the Kali archive -> WAIT (triage); otherwise
  WAIT "awaiting Kali".
* The scanner versions and grype DB status are recorded in `*.scanners.txt` (in the checksums).
* `installer/ci/grype.yaml` ignores nothing; offline fixture tests: `installer/ci/tests/`.
* Reviewed KEV false positives: `installer/ci/kev-false-positives.txt` (exact CVE, package and
  version, with an expiry date; each line approved by a human and recorded in
  `docs/security/exceptions.md`). A listed match is reported as WAIT; any other version or an
  expired entry BLOCKs.
