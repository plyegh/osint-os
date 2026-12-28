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
ARCH="${ARCH:-$(dpkg --print-architecture)}"   # amd64 | arm64 (native builds: run on a host of that arch)
BUILD_MIRROR="${BUILD_MIRROR:-http://http.kali.org/kali}"
PUBLIC_MIRROR="${PUBLIC_MIRROR:-https://kali.download/kali}"
WORK="${WORK:-/var/tmp/osint-os-build}"
OUT="${OUT:-${REPO}/out}"
NAME="osint-os-${VERSION}-${ARCH}"

log() { printf '[build] %s\n' "$*" >&2; }
die() { printf '[build] ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "must run as root"
case "$ARCH" in amd64|arm64) ;; *) die "unsupported ARCH=$ARCH (amd64 or arm64)" ;; esac
for bin in lb debootstrap git gpg xorriso mksquashfs; do
  command -v "$bin" >/dev/null || die "missing build dependency: $bin"
done

# --- 1. Verify the Kali archive key we are about to trust -------------------------------
KEYRING=/usr/share/keyrings/kali-archive-keyring.gpg
[ -s "$KEYRING" ] || die "kali-archive-keyring not installed"
# The keyring must hold EXACTLY the expected primary keys - an extra key would be trusted by
# debootstrap/apt for the whole build. Expected: the pinned 2025 signing key plus Kali's pre-2025
# archive key, which kali-archive-keyring still ships (expires 2027-02-04; Kali lost its private
# key in 2025 and no longer signs with it). Drop the legacy entry once the package removes it.
KALI_KEY_FPR_LEGACY="44C6513A8E4FB3D30875F758ED444FF07D8D0BF6"
expected_fprs="$(printf '%s\n' "$KALI_KEY_FPR" "$KALI_KEY_FPR_LEGACY" | LC_ALL=C sort -u)"
keyring_fprs="$(GNUPGHOME="$(mktemp -d)" gpg --show-keys --with-colons "$KEYRING" 2>/dev/null \
  | awk -F: '$1=="pub"{want=1; next} $1=="sub"{want=0; next} $1=="fpr" && want {print $10; want=0}' \
  | LC_ALL=C sort -u)"
[ -n "$keyring_fprs" ] || die "cannot read $KEYRING"
[ "$keyring_fprs" = "$expected_fprs" ] \
  || die "Kali keyring primary keys differ from the pinned set: got [$(echo "$keyring_fprs" | tr '\n' ' ')] expected [$(echo "$expected_fprs" | tr '\n' ' ')]"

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
# GRUB: "Tor only" live entry, a copy of Kali's forensic entry with our parameter (ISOLINUX has it
# in our own live.cfg.in). check_boot_entries verifies the result.
# The theme shows six entries and does not hint at more: the USB persistence entries move below the
# installer, or "Install OSINT OS" is off the screen.
GRUB_TPL=kali-config/common/bootloaders/grub-pc/grub.cfg
awk '/^menuentry "Live system with USB/ { hold = 1 }
     hold { held = held $0 "\n"; if (/^}/) hold = 0; next }
     /^submenu .Utilities/ { printf "%s\n", held; held = "" }
     /^menuentry "Live system \(.*forensic mode\)"/ { copy = 1 }
     copy { block = block $0 "\n"; if (/^}/) { copy = 0; tor = block
              sub(/"Live system [^"]*"/, "\"Live system (Tor only: no direct connections)\" --hotkey=t", tor)
              sub(/noswap noautomount/, "osint.net=tor-strict", tor); printf "%s%s", tor, block } next }
     { print }
     END { if (held != "") exit 1 }' "$GRUB_TPL" > "$GRUB_TPL.osint" || die "cannot reorder $GRUB_TPL (upstream menu changed?)"
mv "$GRUB_TPL.osint" "$GRUB_TPL"
[ "$(grep -c 'osint\.net=tor-strict' "$GRUB_TPL")" -eq 1 ] || die "cannot add the Tor-only entry to $GRUB_TPL (upstream menu changed?)"
if [ -d "${HERE}/overlay/includes.binary" ]; then
  cp -rT "${HERE}/overlay/includes.binary" kali-config/common/includes.binary
fi
# Installer: OSINT OS finish script (replaces Kali's kali-finish-install; runs postinstall).
if [ -d "${HERE}/overlay/includes.installer" ]; then
  cp -rT "${HERE}/overlay/includes.installer" kali-config/common/includes.installer
  # The installer image also has Kali's word mark, under Debian's names: ours takes their place
  G=kali-config/common/includes.installer/usr/share/graphics
  cp "$G/logo_installer.png" "$G/logo_debian.png"
  for f in logo_debian_dark logo_debian_purple; do cp "$G/logo_installer_dark.png" "$G/$f.png"; done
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

# Security fixes that Kali does not have yet: from Debian, pinned by hash, installed by hook 0400
AHEAD=kali-config/variant-osint/includes.chroot/root/ahead-of-kali
install -d -m 0700 "${AHEAD%/*}"
while read -r arch package version sha url; do
  case "$arch" in ''|'#'*) continue ;; esac
  [ "$arch" = "$ARCH" ] || continue
  log "$package $version from Debian"
  mkdir -p "$AHEAD"
  wget -q --tries=5 --waitretry=20 --https-only --max-redirect=0 -O "$AHEAD/$package.deb" "$url" || die "cannot download $url"
  echo "$sha  $AHEAD/$package.deb" | sha256sum --strict --quiet -c - || die "$package $version: wrong SHA-256"
  [ "$(dpkg-deb -f "$AHEAD/$package.deb" Package Version Architecture | tr '\n' ' ')" = "Package: $package Version: $version Architecture: $arch " ] \
    || die "$url is not $package $version for $arch"
done < "${HERE}/ahead-of-kali.lock"

# --- 4. Configure ------------------------------------------------------------------------
echo "$BUILD_MIRROR" > .mirror
# Hardened kernel command line (verified at boot by osint-selftest). Single source of truth:
# every live entry of both boot menus uses it via @APPEND_LIVE@ / @APPEND_LIVE_FAILSAFE@
# (os/overlay/bootloaders/syslinux_common/live.cfg.in, Kali's grub.cfg); check_boot_entries
# fails the build otherwise. Keep HARDEN="..." on ONE line: verify/static-iso-check.sh and
# verify/boot-test.sh extract it with a single-line sed. The selftest copy
# (os/overlay/.../selftest/checks.d/15-kernel.sh, role 3) must list the same parameters.
# All parameters below are documented for Linux 7.2 (Documentation/admin-guide/kernel-parameters.txt).
#   memory hardening : slab_nomerge init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1
#                      randomize_kstack_offset=on vsyscall=none ia32_emulation=0 debugfs=off pti=on lockdown=integrity
#   LSM              : apparmor=1 security=apparmor
#   DMA / IOMMU      : intel_iommu=on amd_iommu=force_isolation iommu=force iommu.strict=1
#                      iommu.passthrough=0 efi=disable_early_pci_dma - translate and isolate all
#                      device DMA, flush IOTLB synchronously on unmap, and clear PCI bridge
#                      bus-mastering in the EFI stub before the IOMMU is up (malicious
#                      Thunderbolt/PCIe devices). With no IOMMU (most VMs without a vIOMMU)
#                      these are no-ops. If firmware hangs on early PCI DMA, the user can add
#                      efi=no_disable_early_pci_dma at the boot prompt.
#   CPU side channels: mitigations=auto,nosmt spectre_v2=on spec_store_bypass_disable=on
#                      l1tf=full,force mds=full,nosmt tsx=off tsx_async_abort=full,nosmt
#                      kvm.nx_huge_pages=force
#                      nosmt trade-off: SMT is turned off ONLY on CPUs that are vulnerable to a
#                      cross-thread bug (L1TF/MDS/TAA/MMIO/retbleed). Inside a VM (our main
#                      target) the guest usually sees no SMT siblings, so it is a no-op there. On
#                      affected SMT bare metal it halves the logical CPUs; l1tf=full,force also
#                      locks SMT off for that boot (no sysfs re-enable). Security beats throughput.
#   ia32_emulation=0 : no 32-bit programs and no 32-bit system calls (a second entry to the kernel with
#                      its own bugs). The image has no 32-bit program. x86 only.
#   not HARDEN       : live-config.nottyautologin - no login without a password on tty1-6 (live
#                      only); osint.net=tor-strict - "Tor only" entry, read by osint-net-boot.
#   RNG              : random.trust_cpu=off random.trust_bootloader=off - do not credit RDRAND/
#                      RDSEED or a bootloader seed; the kernel's jitter entropy still seeds the
#                      CRNG at boot (since 5.18), so boot does not stall.
HARDEN="slab_nomerge init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1 randomize_kstack_offset=on vsyscall=none ia32_emulation=0 debugfs=off pti=on lockdown=integrity apparmor=1 security=apparmor intel_iommu=on amd_iommu=force_isolation iommu=force iommu.strict=1 iommu.passthrough=0 efi=disable_early_pci_dma mitigations=auto,nosmt spectre_v2=on spec_store_bypass_disable=on l1tf=full,force mds=full,nosmt tsx=off tsx_async_abort=full,nosmt kvm.nx_huge_pages=force random.trust_cpu=off random.trust_bootloader=off"
# arm64 (Apple Silicon VMs: UTM, Parallels, VMware Fusion). Same policy; the x86-only parameters
# (vsyscall, pti, intel/amd IOMMU, spectre_v2/l1tf/mds/tsx, kvm.nx_huge_pages) do not exist there.
#   kpti=1         : arm64 spelling of pti=on (force kernel page-table isolation)
#   ssbd=force-on  : arm64 spelling of spec_store_bypass_disable=on
#   Spectre v2/BHB : on by default on arm64 (only an opt-out exists)
HARDEN_ARM64="slab_nomerge init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1 randomize_kstack_offset=on debugfs=off kpti=1 lockdown=integrity apparmor=1 security=apparmor iommu.strict=1 iommu.passthrough=0 efi=disable_early_pci_dma mitigations=auto,nosmt ssbd=force-on random.trust_cpu=off random.trust_bootloader=off"
FAILSAFE="noeject memtest noapic noapm nodma nomce nolapic nomodeset nosmp nosplash vga=normal"
ARCH_OPTS=()
CONSOLE=""
if [ "$ARCH" = arm64 ]; then
  HARDEN=$HARDEN_ARM64
  FAILSAFE="noeject nomodeset nosmp nosplash"
  # Kali's auto/config leaves the installer out of arm64 live images; ours installs to disk too.
  # Without console= the arm64 kernel makes the serial port named by the ACPI SPCR table its main
  # console: in UTM/QEMU the installer and the disk passphrase prompt would appear there and the
  # window would stay black. Force the screen (kept in the installed system's GRUB too).
  # acpi=nospcr is needed as well: with console=tty0 alone the installer still picks the SPCR port.
  CONSOLE=" console=tty0 acpi=nospcr"
  ARCH_OPTS=(--debian-installer live --memtest none --bootappend-install "net.ifnames=0${CONSOLE}")
fi
# Installed systems (debian-installer from this ISO) boot through their own GRUB: give it the
# same hardened command line (checked at boot by selftest 15-kernel.sh).
install -d -m 0755 kali-config/variant-osint/includes.chroot/etc/default/grub.d
# shellcheck disable=SC2016 # ${GRUB_CMDLINE_LINUX} is expanded by grub-mkconfig, not here
printf '%s\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-} %s"\n' \
  "# OSINT OS (generated by os/build.sh): hardened kernel command line for installed systems." \
  "${HARDEN}${CONSOLE}" > kali-config/variant-osint/includes.chroot/etc/default/grub.d/90-osint-hardening.cfg
lb config -- --variant osint \
  --architectures "$ARCH" \
  --mirror-binary "$PUBLIC_MIRROR" \
  --mirror-chroot "$BUILD_MIRROR" \
  --firmware-binary false --firmware-chroot false \
  --iso-application "OSINT OS" --iso-publisher "OSINT OS project" --iso-volume "OSINT_OS_${VERSION//[^0-9A-Za-z]/_}" \
  --bootappend-live "boot=live components quiet splash noeject live-config.nottyautologin hostname=osint username=osint ${HARDEN}${CONSOLE}" \
  --bootappend-live-failsafe "boot=live components ${FAILSAFE} live-config.nottyautologin hostname=osint username=osint ${HARDEN}${CONSOLE}" \
  --apt-source-archives false \
  --cache-packages true \
  --chroot-squashfs-compression-type zstd \
  --chroot-squashfs-compression-level 19 \
  "${ARCH_OPTS[@]}"
# zstd -19 with 1 MiB blocks: about the same size as xz with 128 KiB blocks (measured on rc9's
# /usr/lib: 354 vs 353 MiB) but several times faster to decompress, i.e. less CPU and a faster
# live boot / first application start on weak machines (docs/optimization.md).
export MKSQUASHFS_OPTIONS="-b 1M"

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
  local f line p bad=0 menus=(binary/boot/grub/grub.cfg)
  [ "$ARCH" != amd64 ] || menus+=(binary/isolinux/live.cfg)   # arm64 is UEFI/GRUB only
  for f in "${menus[@]}"; do
    [ -f "$f" ] || die "boot menu $f missing"
    while IFS= read -r line; do
      for p in $HARDEN live-config.nottyautologin username=osint hostname=osint; do
        case " $line " in *" $p "*) ;; *) log "boot entry in $f lacks '$p': $line"; bad=1 ;; esac
      done
      case "$line" in *username=kali*|*hostname=kali*) log "kali user/hostname in $f: $line"; bad=1 ;; esac
    done < <(grep -E '^[[:space:]]*(append|linux)[[:space:]].*boot=live' "$f")
  done
  for f in "${menus[@]}"; do
    [ "$(grep -Ec '^[[:space:]]*(append|linux)[[:space:]].*boot=live.* osint\.net=tor-strict' "$f")" -eq 1 ] || { log "no Tor-only entry in $f"; bad=1; }
  done
  if [ -n "$CONSOLE" ] && grep -E '^[[:space:]]*linux[[:space:]]' binary/boot/grub/grub.cfg binary/boot/grub/install*.cfg \
    | grep -vF -- "$CONSOLE" | grep .; then die "boot entries without$CONSOLE (listed above)"; fi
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
