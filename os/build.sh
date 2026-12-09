#!/bin/bash
# OSINT OS live ISO build (role ② OS build). Runs as root on Kali (or a Kali chroot/container).
#
#   sudo ./os/build.sh                      # build with defaults
#   BUILD_MIRROR=http://127.0.0.1:3142/kali sudo -E ./os/build.sh   # via a local caching mirror
#
# Supply-chain rules (docs/guidelines.md §6-7):
#   * upstream Kali live-build-config is fetched at a pinned commit and verified
#   * the Kali archive key fingerprint is pinned; every package is verified by APT signatures
#   * the shipped image points at the public HTTPS mirror, never at the build mirror
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "${HERE}/.." && pwd)"
# shellcheck source=/dev/null
. "${HERE}/live-build-config.lock"

VERSION="${VERSION:-$(cat "${REPO}/VERSION" 2>/dev/null || echo 0.0.0-dev)}"
ARCH="${ARCH:-amd64}"
BUILD_MIRROR="${BUILD_MIRROR:-http://http.kali.org/kali}"
PUBLIC_MIRROR="${PUBLIC_MIRROR:-https://http.kali.org/kali}"
WORK="${WORK:-/var/tmp/osint-os-build}"
OUT="${OUT:-${REPO}/out}"
NAME="osint-os-${VERSION}-${ARCH}"

log() { printf '[build] %s\n' "$*" >&2; }
die() { printf '[build] ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "must run as root"
for bin in lb debootstrap git gpg xorriso mksquashfs; do
  command -v "$bin" >/dev/null || die "missing build dependency: $bin"
done

# --- 1. Verify the Kali archive key we are about to trust -------------------------------
KEYRING=/usr/share/keyrings/kali-archive-keyring.gpg
[ -s "$KEYRING" ] || die "kali-archive-keyring not installed"
gpg --show-keys --with-colons "$KEYRING" 2>/dev/null | awk -F: '$1=="fpr"{print $10}' \
  | grep -qx "$KALI_KEY_FPR" || die "Kali keyring does not contain pinned key $KALI_KEY_FPR"

# --- 2. Fetch upstream live-build-config at the pinned commit ----------------------------
rm -rf "$WORK"; mkdir -p "$WORK" "$OUT"
log "fetching live-build-config @ ${LBC_COMMIT}"
git -c advice.detachedHead=false clone -q --filter=blob:none "$LBC_REPO" "$WORK/lbc"
git -C "$WORK/lbc" checkout -q "$LBC_COMMIT"
[ "$(git -C "$WORK/lbc" rev-parse HEAD)" = "$LBC_COMMIT" ] || die "live-build-config commit mismatch"
cd "$WORK/lbc"

# --- 3. Overlay our variant + OS overlay (role ③) + OSINT OS payload ---------------------
cp -rT "${HERE}/kali-config/variant-osint" kali-config/variant-osint
# VM-first, minimal attack surface: drop firmware blobs, RDP server and host->guest agents
rm -f kali-config/common/package-lists/hardware-support.list.chroot \
      kali-config/common/package-lists/virtualization.list.chroot \
      kali-config/common/package-lists/linux-headers.list.chroot
if [ -d "${HERE}/overlay/includes.chroot" ]; then
  cp -rT "${HERE}/overlay/includes.chroot" kali-config/variant-osint/includes.chroot
fi
if [ -d "${HERE}/overlay/hooks" ]; then
  mkdir -p kali-config/variant-osint/hooks/live
  cp -rT "${HERE}/overlay/hooks" kali-config/variant-osint/hooks/live
fi
if [ -d "${HERE}/overlay/bootloaders" ]; then
  cp -rT "${HERE}/overlay/bootloaders" kali-config/common/bootloaders
fi
if [ -d "${HERE}/overlay/includes.binary" ]; then
  cp -rT "${HERE}/overlay/includes.binary" kali-config/common/includes.binary
fi
# Payload: application source + pinned wheels, installed by hook 0500-osint-os-install
if [ -n "${PAYLOAD_DIR:-}" ]; then
  # Pre-staged payload (e.g. staged outside a network-restricted build chroot). The install hook
  # re-verifies MANIFEST.sha256 and every wheel hash, so a tampered copy fails the build.
  [ -s "${PAYLOAD_DIR}/MANIFEST.sha256" ] || die "PAYLOAD_DIR has no MANIFEST.sha256"
  mkdir -p kali-config/variant-osint/includes.chroot/opt
  cp -rT "${PAYLOAD_DIR}" kali-config/variant-osint/includes.chroot/opt/osint-os-payload
elif [ -x "${REPO}/installer/stage-payload.sh" ]; then
  "${REPO}/installer/stage-payload.sh" "$(pwd)/kali-config/variant-osint/includes.chroot/opt/osint-os-payload"
fi

# --- 4. Configure ------------------------------------------------------------------------
echo "$BUILD_MIRROR" > .mirror
# Hardened kernel command line (verified at boot by osint-selftest)
HARDEN="slab_nomerge init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1 randomize_kstack_offset=on vsyscall=none debugfs=off pti=on lockdown=integrity apparmor=1 security=apparmor"
lb config -- --variant osint \
  --architectures "$ARCH" \
  --mirror-binary "$PUBLIC_MIRROR" \
  --mirror-chroot "$BUILD_MIRROR" \
  --firmware-binary false --firmware-chroot false \
  --iso-application "OSINT OS" --iso-publisher "OSINT OS project" --iso-volume "OSINT_OS_${VERSION//[^0-9A-Za-z]/_}" \
  --bootappend-live "boot=live components quiet splash noeject hostname=osint username=osint ${HARDEN}" \
  --bootappend-live-failsafe "boot=live components noeject memtest noapic noapm nodma nomce nolapic nomodeset nosmp nosplash vga=normal ${HARDEN}" \
  --apt-source-archives false \
  --cache-packages true

# --- 5. Build ----------------------------------------------------------------------------
log "lb build (this takes a while)"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$REPO" log -1 --format=%ct 2>/dev/null || date +%s)}"
export SOURCE_DATE_EPOCH
lb build 2>&1 | tee "$OUT/${NAME}.build.log"
ISO="$(ls -1 ./*.iso 2>/dev/null | head -1)"
[ -n "$ISO" ] || die "no ISO produced (see $OUT/${NAME}.build.log)"

# --- 6. Outputs: ISO, package manifest (for CVE scanning), checksums ---------------------
mv "$ISO" "$OUT/${NAME}.iso"
cp chroot.packages.live "$OUT/${NAME}.packages" 2>/dev/null || \
  chroot chroot dpkg-query -W -f '${Package}\t${Version}\n' > "$OUT/${NAME}.packages"
( cd "$OUT" && sha256sum "${NAME}.iso" > "${NAME}.iso.sha256" && sha512sum "${NAME}.iso" > "${NAME}.iso.sha512" )
log "done: $OUT/${NAME}.iso"
