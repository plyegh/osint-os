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
# Installer: OSINT OS finish script (replaces Kali's kali-finish-install; runs postinstall).
if [ -d "${HERE}/overlay/includes.installer" ]; then
  cp -rT "${HERE}/overlay/includes.installer" kali-config/common/includes.installer
fi
# Payload: application source + pinned wheels, installed by hook 0500-osint-os-install
if [ -n "${PAYLOAD_DIR:-}" ]; then
  # Pre-staged payload (e.g. staged outside a network-restricted build chroot). It is verified
  # against THIS repo before use: commit, byte-identical locks/files, a reproducible rebuild of the
  # app wheel and every dependency wheel hash (installer/verify-payload.sh, review finding M-8).
  [ -s "${PAYLOAD_DIR}/MANIFEST.sha256" ] || die "PAYLOAD_DIR has no MANIFEST.sha256"
  "${REPO}/installer/verify-payload.sh" "${PAYLOAD_DIR}" "${REPO}" || die "pre-staged payload does not match this repo"
  mkdir -p kali-config/variant-osint/includes.chroot/opt
  cp -rT "${PAYLOAD_DIR}" kali-config/variant-osint/includes.chroot/opt/osint-os-payload
elif [ -x "${REPO}/installer/stage-payload.sh" ]; then
  "${REPO}/installer/stage-payload.sh" "$(pwd)/kali-config/variant-osint/includes.chroot/opt/osint-os-payload"
fi

# --- 4. Configure ------------------------------------------------------------------------
echo "$BUILD_MIRROR" > .mirror
# Hardened kernel command line (verified at boot by osint-selftest). Single source of truth:
# every live entry of both boot menus uses it via @APPEND_LIVE@ / @APPEND_LIVE_FAILSAFE@
# (os/overlay/bootloaders/syslinux_common/live.cfg.in, Kali's grub.cfg); check_boot_entries
# fails the build otherwise.
HARDEN="slab_nomerge init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1 randomize_kstack_offset=on vsyscall=none debugfs=off pti=on lockdown=integrity apparmor=1 security=apparmor"
# Installed systems (debian-installer from this ISO) boot through their own GRUB: give it the
# same hardened command line (checked at boot by selftest 15-kernel.sh).
install -d -m 0755 kali-config/variant-osint/includes.chroot/etc/default/grub.d
# shellcheck disable=SC2016 # ${GRUB_CMDLINE_LINUX} is expanded by grub-mkconfig, not here
printf '%s\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-} %s"\n' \
  "# OSINT OS (generated by os/build.sh): hardened kernel command line for installed systems." \
  "$HARDEN" > kali-config/variant-osint/includes.chroot/etc/default/grub.d/90-osint-hardening.cfg
lb config -- --variant osint \
  --architectures "$ARCH" \
  --mirror-binary "$PUBLIC_MIRROR" \
  --mirror-chroot "$BUILD_MIRROR" \
  --firmware-binary false --firmware-chroot false \
  --iso-application "OSINT OS" --iso-publisher "OSINT OS project" --iso-volume "OSINT_OS_${VERSION//[^0-9A-Za-z]/_}" \
  --bootappend-live "boot=live components quiet splash noeject hostname=osint username=osint ${HARDEN}" \
  --bootappend-live-failsafe "boot=live components noeject memtest noapic noapm nodma nomce nolapic nomodeset nosmp nosplash vga=normal hostname=osint username=osint ${HARDEN}" \
  --apt-source-archives false \
  --cache-packages true

# --- 5. Build ----------------------------------------------------------------------------
# The stages of `lb build` (bootstrap, chroot, installer, binary, source) are run one by one so
# that the image can be fixed between the installer and the binary stage: live-build's
# installer_debian-installer writes "deb [trusted=yes] file:/run/live/medium ..." (an UNSIGNED
# local pool) as the first line of the live system's sources.list after all chroot hooks ran.
# Only live sessions would use it; the debian-installer (install menu entries) reads the pool
# from the medium itself and apt-setup writes the target's sources.list from the mirror preseed.
strip_unsigned_local_pool() {
  local sl=chroot/etc/apt/sources.list
  if [ -f "$sl" ] && grep -q 'file:/run/live/medium' "$sl"; then
    sed -i '\#^[[:space:]]*deb[[:space:]].*file:/run/live/medium#d' "$sl"
    log "removed the unsigned local pool (file:/run/live/medium) from the image's sources.list"
  fi
  rm -f chroot/var/lib/apt/lists/_run_live_medium_*
  if grep -Eqs '^[[:space:]]*deb.*(trusted=yes|file:)' "$sl" chroot/etc/apt/sources.list.d/*.list; then
    die "unsigned or local APT source left in the image: $(grep -Ehs '^[[:space:]]*deb.*(trusted=yes|file:)' "$sl" chroot/etc/apt/sources.list.d/*.list | head -1)"
  fi
}

# Every live boot entry (ISOLINUX + GRUB) must carry the hardened command line and the osint
# user/hostname: the bootloader templates use @APPEND_LIVE@, i.e. --bootappend-live above.
check_boot_entries() {
  local f line p bad=0
  for f in binary/isolinux/live.cfg binary/boot/grub/grub.cfg; do
    [ -f "$f" ] || die "boot menu $f missing"
    while IFS= read -r line; do
      for p in $HARDEN username=osint hostname=osint; do
        case " $line " in *" $p "*) ;; *) log "boot entry in $f lacks '$p': $line"; bad=1 ;; esac
      done
      case "$line" in *username=kali*|*hostname=kali*) log "kali user/hostname in $f: $line"; bad=1 ;; esac
    done < <(grep -E '^[[:space:]]*(append|linux)[[:space:]].*boot=live' "$f")
  done
  [ "$bad" -eq 0 ] || die "live boot entries without the hardened command line"
}

log "lb build stages (this takes a while)"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$REPO" log -1 --format=%ct 2>/dev/null || date +%s)}"
export SOURCE_DATE_EPOCH
{
  lb bootstrap
  lb chroot
  lb installer
  strip_unsigned_local_pool
  lb binary
  lb source
} 2>&1 | tee "$OUT/${NAME}.build.log"
check_boot_entries
ISO="$(find . -maxdepth 1 -name '*.iso' -type f | sort | head -1)"
[ -n "$ISO" ] || die "no ISO produced (see $OUT/${NAME}.build.log)"

# --- 6. Outputs: ISO, package manifest (for CVE scanning), checksums ---------------------
mv "$ISO" "$OUT/${NAME}.iso"
# shellcheck disable=SC2016 # dpkg-query format string, not a shell expansion
cp chroot.packages.live "$OUT/${NAME}.packages" 2>/dev/null || \
  chroot chroot dpkg-query -W -f '${Package}\t${Version}\n' > "$OUT/${NAME}.packages"
( cd "$OUT" && sha256sum "${NAME}.iso" > "${NAME}.iso.sha256" && sha512sum "${NAME}.iso" > "${NAME}.iso.sha512" )
log "done: $OUT/${NAME}.iso"
