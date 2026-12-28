#!/bin/bash
# OSINT OS (role 9): CI build of the live ISO inside the official Kali rolling container
# (pinned by digest in .github/workflows/build-iso.yml, run with --privileged for live-build).
#
#   installer/ci/build-in-container.sh            (cwd = repository root, mounted at /src)
#
# Produces in out/: the ISO, *.packages (dpkg manifest), *.spdx.json + *.cdx.json (SBOM of the
# image root filesystem, syft), *.grype.json (scan), *.debsecan.txt, *.payload-BUILDINFO, *.size.txt,
# *.sources.tsv (source packages of everything on the ISO, installer/release/sources.py), SHA256SUMS and
# SHA512SUMS; in out/source-index/ Kali's signed source index before and after the build. Fails on a fixable Critical/High finding (docs/guidelines.md 7.5)
# on an ISO larger than installer/ci/iso-size.sh allows, and on any release asset >= 2 GiB.
#
# Tools (live-build, syft, grype, debsecan) come from the Kali archive: verified by APT
# signatures (kali-archive-keyring, fingerprint pinned in os/live-build-config.lock).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8

REPO="$(pwd)"
OUT="${OUT:-${REPO}/out}"
WORK="${WORK:-/var/tmp/osint-os-build}"
MAX_ASSET=$((2 * 1024 * 1024 * 1024 - 1))
GRYPE_CONFIG="${REPO}/installer/ci/grype.yaml"
# Kali rolling has no grype feed; match Debian packages against Debian unstable (see below).
GRYPE_DISTRO="${GRYPE_DISTRO:-debian:unstable}"

log() { printf '[ci-build] %s\n' "$*" >&2; }
die() { printf '[ci-build] ERROR: %s\n' "$*" >&2; exit 1; }

[ -f os/build.sh ] || die "run from the repository root"

ARCH="$(dpkg --print-architecture)"
case "$ARCH" in
	amd64) BOOT_PKGS=(isolinux syslinux syslinux-common syslinux-efi grub-pc-bin grub-efi-amd64-bin grub-efi-amd64-unsigned) ;;
	arm64) BOOT_PKGS=(grub-efi-arm64-bin grub-efi-arm64-unsigned) ;;   # UEFI only
	*) die "unsupported architecture $ARCH" ;;
esac

log "installing build dependencies from the Kali archive ($ARCH)"
apt-get update -q
apt-get install -y -q --no-install-recommends \
	ca-certificates kali-archive-keyring gpgv live-build debootstrap git gnupg xorriso squashfs-tools \
	cpio dosfstools mtools wget file "${BOOT_PKGS[@]}" python3 python3-venv syft grype debsecan
git config --global --add safe.directory "$REPO"

# Kali takes a version out of its source index as soon as a newer one comes. The indexes of before and after the
# build still name the versions that are on the ISO; the release fetches the sources with them (docs/SOURCES.md).
source_index() {
	python3 -I installer/release/sources.py index --out "$OUT/source-index/$1" \
		--keyring /usr/share/keyrings/kali-archive-keyring.gpg "$ARCH"
}
log "building ISO"
mkdir -p "$OUT"
source_index before
OUT="$OUT" WORK="$WORK" ./os/build.sh
source_index after
ISO="$(find "$OUT" -maxdepth 1 -name 'osint-os-*.iso' | head -n 1)"
[ -n "$ISO" ] || die "no ISO in $OUT"
NAME="$(basename "$ISO" .iso)"
CHROOT="$WORK/lbc/chroot"
# Recorded and published with the other files. A too large ISO fails at the end, after the scans have reported.
SIZE_FAILED=0
installer/ci/iso-size.sh "$ISO" "${OUT}/${NAME}.size.txt" >&2 || SIZE_FAILED=1
[ -d "$CHROOT/usr" ] || die "live-build chroot not found at $CHROOT (needed for the SBOM)"

# Needs what os/build.sh leaves in $WORK/lbc: chroot, binary, cache/packages.binary.
log "list of the source packages"
SOURCES_FAILED=0
python3 -I installer/release/sources.py collect --lbc "$WORK/lbc" --packages "$OUT/$NAME.packages" \
	--index "$OUT/source-index/before" --index "$OUT/source-index/after" \
	--out "$OUT/$NAME.sources.tsv" || SOURCES_FAILED=1

# Record the exact scanner versions (and grype DB status) next to the scan results; this file is
# part of SHA256SUMS. KEV support depends on the grype version (vulnerability.knownExploited).
{
	echo "# scanner versions used for ${NAME}"
	syft version 2>&1 || echo "syft version: FAILED"
	echo
	grype version 2>&1 || echo "grype version: FAILED"
} > "${OUT}/${NAME}.scanners.txt"
log "SBOM (syft $(syft version -o json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])' || echo '?'))"
syft scan "dir:${CHROOT}" --source-name "$NAME" \
	-o "spdx-json=${OUT}/${NAME}.spdx.json" -o "cyclonedx-json=${OUT}/${NAME}.cdx.json"
if [ -f "$CHROOT/usr/share/osint-os/BUILDINFO" ]; then
	cp "$CHROOT/usr/share/osint-os/BUILDINFO" "$OUT/${NAME}.payload-BUILDINFO"
fi

# Vulnerability gate. Kali limitation: grype has no Kali feed. Debian-derived packages are
# matched against the Debian "unstable" data (Kali rolling tracks testing/unstable); packages
# with a Kali-only version (+kali / 0kali) are only matched by name/version upstream data, and
# Kali-only tools (not in Debian) are not covered at all. Python wheels in /opt/osint-os are
# matched against GHSA/OSV. Accepted exceptions: installer/ci/grype.yaml (mirrors
# docs/security/exceptions.md, each with reason + expiry).
log "grype scan (gate: docs/security/release-gate.md)"
grype db update
{ echo; grype db status 2>&1 || echo "grype db status: FAILED"; } >> "${OUT}/${NAME}.scanners.txt"
# No --only-fixed / severity filter here: the gate needs the unfiltered output to see every
# KEV (any severity, any fix state); ignore rules keep matches under "ignoredMatches".
grype "sbom:${OUT}/${NAME}.spdx.json" --distro "$GRYPE_DISTRO" -c "$GRYPE_CONFIG" \
	-o json --file "${OUT}/${NAME}.grype.json" || true
python3 -I - "${OUT}/${NAME}.grype.json" <<'PY' | tee "${OUT}/${NAME}.scan-summary.txt"
import collections, json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
sev = collections.Counter()
for m in data.get("matches") or []:
    v = (m or {}).get("vulnerability") or {}
    fixed = (v.get("fix") or {}).get("state") == "fixed"
    sev[(str(v.get("severity") or "Unknown"), fixed)] += 1
for (s, fixed), n in sorted(sev.items()):
    print(f"{s:10} {'fixable' if fixed else 'no-fix ':8} {n}")
PY
# Gate (docs/security/release-gate.md): block on KEV, on debs Kali already ships fixed, and on
# components OSINT OS pins itself; Debian-only fixes are listed as "awaiting Kali" (WAIT).
apt-cache dumpavail | awk '/^Package: /{p=$2} /^Version: /{print p, $2}' > "$WORK/kali-available.txt"
if python3 -I "${REPO}/installer/ci/release-gate.py" "${OUT}/${NAME}.grype.json" \
	"$WORK/kali-available.txt" "${OUT}/${NAME}.gate.txt"; then
	GATE_FAILED=0
else
	GATE_FAILED=1
fi
head -n 200 "${OUT}/${NAME}.gate.txt" >&2

log "debsecan (Debian security tracker, suite sid) on the image package list"
debsecan --suite sid --only-fixed --format summary \
	--status "$CHROOT/var/lib/dpkg/status" > "${OUT}/${NAME}.debsecan.txt" 2>&1 || true

log "checksums"
(
	cd "$OUT"
	# The list lives outside OUT: a redirect into OUT would make find list the list itself.
	assets="$(mktemp)"
	find . -maxdepth 1 -type f ! -name 'SHA*SUMS' ! -name '*.build.log' ! -name '*.iso.sha256' \
		! -name '*.iso.sha512' ! -name '.*' -printf '%f\n' | sort > "$assets"
	xargs -a "$assets" sha256sum -- > SHA256SUMS
	xargs -a "$assets" sha512sum -- > SHA512SUMS
	rm -f "$assets"
)
while IFS= read -r -d '' f; do
	[ "$(stat -c %s "$f")" -le "$MAX_ASSET" ] || die "$(basename "$f") is >= 2 GiB (GitHub release limit)"
done < <(find "$OUT" -maxdepth 1 -type f -print0)

[ "$SOURCES_FAILED" -eq 0 ] || die "no complete list of the source packages (see above)"
[ "$SIZE_FAILED" -eq 0 ] || die "the ISO is too large (see ${NAME}.size.txt)"
[ "$GATE_FAILED" -eq 0 ] || die "release gate: BLOCK findings (see ${NAME}.gate.txt)"
log "done: $(ls "$OUT")"
