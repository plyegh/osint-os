# Security policy

Korean: [SECURITY.ko.md](SECURITY.ko.md)

OSINT OS is a security-first distribution: when in doubt we choose the safer default. Thank you
for helping keep it and its users safe.

## Reporting a vulnerability

**Please do not open a public issue for security problems.** Use GitHub's private vulnerability
reporting instead: repository → **Security** → **Report a vulnerability**
(<https://github.com/plyegh/osint-os/security/advisories/new>).

Please include the affected release (or commit), what an attacker can achieve, and steps to
reproduce. We aim to acknowledge within 3 days and follow the remediation targets of
[docs/guidelines.md §7.4](docs/guidelines.md): KEV-listed or Critical 48 h, High 7 days, Medium
next regular release. Fixes are announced in the release notes and as a GitHub Security
Advisory (CVE ID, impact, action taken). We credit reporters unless you prefer otherwise.

In scope: everything in this repository: the `osint` engine/CLI, OSINT Studio, the AI gateway
(`osint-mcp`, policy), the build and release pipeline, the OS hardening overlay, and the way we
pin and install third-party tools (`installer/`). Vulnerabilities in upstream projects (Kali
packages, Maigret, …) should go to those projects; tell us too if OSINT OS ships them in an
exploitable way.

## Supported versions

| Version | Supported |
|---|---|
| latest release | yes: security fixes |
| previous release | critical fixes only, for 30 days after a new release |
| older releases, `main` snapshots | no: please upgrade |

OSINT OS is a rolling, live-boot distribution. Inside a running system `osint update`
(`/usr/lib/osint-os/osint-update`) applies signed Kali package updates and prints a
vulnerability summary (debsecan + OSV for the pinned Python environments). Pinned Python libraries
and tools and the catalog change only with a new release. An installed system reaches a new release with its
update bundle ([docs/INSTALL.md section 5](docs/INSTALL.md)) or the new ISO.

## Verifying a release

Every release ships `SHA256SUMS`, `SHA512SUMS`, an SBOM (`*.spdx.json`, `*.cdx.json`), the
package manifest (`*.packages`) and the vulnerability scan (`*.grype.json`,
`*.scan-summary.txt`, `*.debsecan.txt`). The ISO and the checksum files carry a SLSA build
provenance attestation produced by GitHub Actions (`actions/attest-build-provenance`, signed via
Sigstore).

```sh
# 1. integrity: the file you downloaded is the one that was released
sha256sum -c SHA256SUMS --ignore-missing

# 2. provenance: it was built by this repository's build-iso workflow from a tagged commit
#    (put in your file name and the version of the release)
gh attestation verify osint-os-<version>-amd64.iso --repo plyegh/osint-os \
  --signer-workflow plyegh/osint-os/.github/workflows/build-iso.yml --source-ref refs/tags/v<version>
```

Both commands must succeed. The first one alone only shows that the file is complete: somebody who can change the
release page can change `SHA256SUMS`, too. The second checks the Sigstore signature, that this workflow of
`plyegh/osint-os` made the file, and that it did so for the tag. Do not boot an ISO that fails either check.

Update bundles (`osint-os-update-*.tar.gz`) have no signature of their own, but the same attestation: check them with
the same command. Install them only through the command in [docs/INSTALL.md section 5](docs/INSTALL.md): it checks and
runs a copy that other programs cannot change. The bundle is reproducible: anybody can rebuild it with
`installer/build-update.sh <commit of the previous release> out/` from the release commit and compare.

## Supply chain

* Kali packages: APT signature verification; the Kali archive key fingerprint is pinned in
  `os/live-build-config.lock`; the upstream live-build-config is pinned by commit.
* Python: every wheel in the image is pinned by version **and** SHA-256
  (`installer/locks/*.txt`, `pip --require-hashes --only-binary :all:`); no source builds, no
  network access during image assembly; `/opt/osint-os` contents are recorded in manifests that
  `osint tools verify` re-checks.
* External tools: `installer/tools.lock.json` (version, wheel hash, OSV review, security notes,
  launcher shims that disable phone-home and argument-injection paths).
* CI: actions pinned by commit SHA, least-privilege `permissions:`, hash-locked tooling, daily
  re-scan of the latest release SBOM and all locks (`scan-daily`), Dependabot.
* Release gate: a fixable Critical/High finding fails the build (exceptions only via
  `docs/security/exceptions.md`, with reason, expiry and human approval).
  Limitation: scanners have no Kali feed; Debian-derived packages are matched against Debian
  unstable data, Kali-only packages are covered by Kali's own updates only.
