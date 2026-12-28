#!/bin/bash
# OSINT OS install test (role 13): "install from the ISO onto an empty VM disk, reboot, verify".
#
#   verify/install-test.sh ISO [--out DIR] [--disk-gb N] [--install-timeout S] [--boot-timeout S]
#                              [--keep-disk] [--uefi] [--boot-only DISK.qcow2]
#
# Phase 1 (install): boots the ISO's installer kernel (/install/gtk) with the SHIPPED
#   "Install OSINT OS (easy ...)" command line (taken from isolinux/live.cfg, label install-easy)
#   at the same priority the user gets (priority=high), so any question the user would see and
#   the preseed does not answer makes this test hang (-> TIMEOUT + screenshots).
#   Test-only additions on the kernel command line: the three answers the user types
#   (user password, disk passphrase, "write changes to disk" = yes) and a late_command that
#   adds "console=ttyS0 osint.selftest=1" to the installed GRUB (from a tiny extra initrd).
# Phase 2 (first boot of the installed disk, through its own GRUB, no ISO attached):
#   unlocks LUKS on the serial console, waits for "OSINT-SELFTEST: PASS|FAIL n/m",
#   logs in on the serial console as osint and runs the CLI demo (verify/lib/install-demo.sh),
#   then screenshots the graphical login screen.
# --keep-disk keeps the installed disk as DIR/disk.qcow2 and its test secrets in
#   /tmp/verify/.install-secrets (0600, outside DIR); --boot-only DISK re-runs phase 2 on it.
#   Two runs at once (VERIFY_PARALLEL=1): give each its own INSTALL_SECRETS_FILE.
# Outputs in --out: install-*.png, serial-boot.log, demo transcript, result.env.
# The test passwords are random per run and never written to the outputs.
# No KVM here: TCG. Networking: user-mode NAT, nothing inbound. At most 2 vCPU / 4096 MB.
set -euo pipefail
export LC_ALL=C

HERE="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
die() { echo "install-test: $*" >&2; exit 2; }
log() { printf '[install-test %s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }

ISO="" OUTDIR="" DISK_GB=30 ITIMEOUT=10800 BTIMEOUT=2400 KEEP=0 UEFI=0 BOOT_ONLY=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		--out) OUTDIR="$2"; shift 2 ;;
		--disk-gb) DISK_GB="$2"; shift 2 ;;
		--install-timeout) ITIMEOUT="$2"; shift 2 ;;
		--boot-timeout) BTIMEOUT="$2"; shift 2 ;;
		--keep-disk) KEEP=1; shift ;;
		--uefi) UEFI=1; shift ;;
		--boot-only) BOOT_ONLY="$(readlink -f "$2")"; shift 2 ;;
		-h|--help) sed -n '2,23p' "$0"; exit 0 ;;
		-*) die "unknown option $1" ;;
		*) [ -z "$ISO" ] || die "only one ISO"; ISO="$1"; shift ;;
	esac
done
[ -n "$ISO" ] && [ -f "$ISO" ] || die "usage: install-test.sh ISO [--out DIR]"
for t in qemu-img xorriso python3 cpio gzip openssl; do command -v "$t" >/dev/null || die "missing $t"; done
# shellcheck source=SCRIPTDIR/lib/arch.sh
. "$HERE/lib/arch.sh"
iso_arch_setup "$ISO" "$REPO" || die "cannot set up QEMU for this ISO"
[ "$ISO_ARCH" != arm64 ] || UEFI=1   # arm64 has no BIOS
# The installer's kernel is started directly. OVMF does not look at the drives then and leaves the IDE ports of the
# old PC machine switched off: the installer would find no CD. A SATA drive needs no such preparation.
if [ "$ISO_ARCH" = amd64 ] && [ "$UEFI" -eq 1 ]; then
	QEMU_CDROM=(-device "ich9-ahci,id=sata" -device "ide-cd,drive=cd0,bus=sata.0"
		-drive "file=$ISO,media=cdrom,readonly=on,if=none,id=cd0,format=raw")
fi
if [ "${VERIFY_PARALLEL:-0}" != 1 ] && pgrep -f "^qemu-system-" >/dev/null; then die "another qemu-system is running (one at a time)"; fi

FW=bios; [ "$UEFI" -eq 1 ] && FW=uefi
OUTDIR="${OUTDIR:-/tmp/verify/install-$FW}"
rm -rf "$OUTDIR"; mkdir -p "$OUTDIR" /tmp/verify
WORK="$(mktemp -d /tmp/verify/install.XXXXXX)"
MON="$WORK/hmp.sock" SER="$WORK/serial.sock"
DISK="$WORK/disk.qcow2"
QPID=""
cleanup() {
	if [ -n "$QPID" ] && kill -0 "$QPID" 2>/dev/null; then
		python3 "$HERE/lib/hmp.py" "$MON" quit >/dev/null 2>&1 || true
		sleep 2; kill "$QPID" 2>/dev/null || true; sleep 1; kill -9 "$QPID" 2>/dev/null || true
	fi
	if [ "$KEEP" -eq 1 ] && [ -f "$DISK" ]; then mv "$DISK" "$OUTDIR/disk.qcow2"; fi
	rm -rf "$WORK"
}
trap cleanup EXIT
shot() { python3 "$HERE/lib/hmp.py" --png "$MON" "$OUTDIR/$1.png" >/dev/null 2>&1 && log "screenshot $1.png" || log "screenshot $1 failed"; }
R() { echo "$1" >>"$OUTDIR/result.env"; }

# Random per-run secrets (exported for serial_drive.py; never written to OUTDIR).
SECRETS_FILE="${INSTALL_SECRETS_FILE:-/tmp/verify/.install-secrets}"   # own file per run when runs overlap
if [ -n "$BOOT_ONLY" ]; then
	[ -f "$BOOT_ONLY" ] && [ -f "$SECRETS_FILE" ] || die "--boot-only needs the disk and $SECRETS_FILE from a --keep-disk run"
	# shellcheck disable=SC1090
	. "$SECRETS_FILE"
	cp "$BOOT_ONLY" "$DISK"
	KEEP=1
else
	OSINT_TEST_USERPW="Ot-$(openssl rand -hex 12)"
	OSINT_TEST_LUKSPW="Lk-$(openssl rand -hex 12)"
	if [ "$KEEP" -eq 1 ]; then
		[ ! -e "$SECRETS_FILE" ] || mv "$SECRETS_FILE" "$SECRETS_FILE.old.$(date +%s)"      # they open the disk of an earlier run
		( umask 077; printf 'OSINT_TEST_USERPW=%s\nOSINT_TEST_LUKSPW=%s\n' "$OSINT_TEST_USERPW" "$OSINT_TEST_LUKSPW" >"$SECRETS_FILE" )
	fi
fi
export OSINT_TEST_USERPW OSINT_TEST_LUKSPW

R "ISO=$ISO"; R "FW=$FW"; R "ARCH=$ISO_ARCH"; R "ACCEL=tcg"; R "QEMU_VERSION=$("$QEMU_BIN" --version | head -1)"
R "ISO_SHA256=$(sha256sum "$ISO" | cut -d' ' -f1)"

# --- shipped easy-install entry ----------------------------------------------------------
EX="$WORK/iso"; mkdir -p "$EX"
xorriso -osirrox on -indev "$ISO" -extract /install/gtk/vmlinuz "$EX/vmlinuz" \
	-extract /install/gtk/initrd.gz "$EX/initrd.gz" \
	-extract /boot/grub/install_start.cfg "$EX/install_start.cfg" \
	-extract /preseed/osint-easy.cfg "$EX/osint-easy.cfg" >/dev/null 2>&1 \
	|| die "cannot extract installer kernel / menus / preseed from the ISO"
if [ "$ISO_ARCH" = arm64 ]; then
	grep -A1 "Install OSINT OS (easy" "$EX/install_start.cfg" >"$EX/easy.cfg"
	APPEND="$(grub_append "$EX/easy.cfg" '^/install/')"
else
xorriso -osirrox on -indev "$ISO" -extract /isolinux/live.cfg "$EX/live.cfg" >/dev/null 2>&1 || die "no isolinux/live.cfg"
APPEND="$(awk '/^label install-easy$/{f=1;next} /^label /{f=0} f && $1=="append"{ $1=""; sub(/^ /,""); print; exit }' "$EX/live.cfg")"
fi
[ -n "$APPEND" ] || die "no easy-install entry in the boot menu"
grep -q "Install OSINT OS (easy" "$EX/install_start.cfg" || die "GRUB (UEFI) menu lacks the easy-install entry"
grep -q 'file=/cdrom/preseed/osint-easy.cfg' "$EX/install_start.cfg" || die "GRUB easy-install entry does not load the preseed"
R "SHIPPED_INSTALL_APPEND=$APPEND"

if [ "$ISO_ARCH" = arm64 ]; then   # else the installer runs on the serial port, not on the screen
	case " ${APPEND%% ---*} " in *" console=tty0 acpi=nospcr "*) ;; *) die "arm64 easy-install entry lacks console=tty0 acpi=nospcr" ;; esac
fi

# Test-only late_command: serial console + self-test on the installed GRUB, no splash.
mkdir -p "$WORK/extra"
sed "s/@TTY@/$SERIAL_TTY/" >"$WORK/extra/osint-test-late.sh" <<'EOF'
#!/bin/sh
# install-test.sh only (not shipped): make the installed system testable over the serial port.
cat >/target/etc/default/grub.d/99-osint-install-test.cfg <<'G'
GRUB_CMDLINE_LINUX_DEFAULT=""
GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-} console=tty0 console=@TTY@,115200 osint.selftest=1"
GRUB_TERMINAL="console serial"
GRUB_SERIAL_COMMAND="serial --speed=115200"
G
in-target update-grub
EOF
chmod 0755 "$WORK/extra/osint-test-late.sh"
( cd "$WORK/extra" && find . | cpio -o -H newc --quiet | gzip -9 ) >"$WORK/extra.cpio.gz"
cat "$EX/initrd.gz" "$WORK/extra.cpio.gz" >"$WORK/initrd-test.gz"

# The answers the user types. Values without spaces; d-i reads them from the command line.
SECRETS="passwd/user-password=$OSINT_TEST_USERPW passwd/user-password-again=$OSINT_TEST_USERPW"
SECRETS+=" partman-crypto/passphrase=$OSINT_TEST_LUKSPW partman-crypto/passphrase-again=$OSINT_TEST_LUKSPW"
SECRETS+=" partman-lvm/confirm=true"
# Kernel parameters before '---' are for the installer only; insert ours there.
case "$APPEND" in *" --- "*|*" ---") ;; *) die "easy-install entry has no '---' separator" ;; esac
CMDLINE="${APPEND%% ---*} $SECRETS preseed/late_command=/osint-test-late.sh ---${APPEND#* ---}"

[ -n "$BOOT_ONLY" ] || qemu-img create -q -f qcow2 "$DISK" "${DISK_GB}G"
# shellcheck disable=SC2054  # commas are QEMU option syntax
BASE=("$QEMU_BIN" -name osint-install-test "${QEMU_MACHINE[@]}"
	-smp 2 -m 4096 -display none -monitor "unix:$MON,server,nowait"
	-nic user,model=virtio-net-pci -drive "file=$DISK,if=virtio,format=qcow2,cache=unsafe"
	-no-reboot)
if [ "$UEFI" -eq 1 ]; then
	CODE=$FW_CODE VARS=$FW_VARS
	[ -f "$CODE" ] && [ -f "$VARS" ] || die "UEFI firmware not found ($CODE)"
	cp "$VARS" "$WORK/vars.fd"
	BASE+=(-drive "if=pflash,format=raw,unit=0,readonly=on,file=$CODE"
		-drive "if=pflash,format=raw,unit=1,file=$WORK/vars.fd")
fi

# --- phase 1: install --------------------------------------------------------------------
iresult=SKIPPED   # --boot-only
if [ -z "$BOOT_ONLY" ]; then
log "phase 1: installing ($FW, TCG; timeout ${ITIMEOUT}s)"
"${BASE[@]}" "${QEMU_CDROM[@]}" -serial "file:$OUTDIR/serial-install.log" \
	-kernel "$EX/vmlinuz" -initrd "$WORK/initrd-test.gz" -append "$CMDLINE" & QPID=$!
t0=$(date +%s) n=0 iresult=""
while :; do
	sleep 30
	el=$(( $(date +%s) - t0 ))
	if ! kill -0 "$QPID" 2>/dev/null; then rc=0; wait "$QPID" || rc=$?; QPID=""
		# the guest reboots and QEMU ends with 0; anything else is QEMU itself (such as out of memory)
		if [ "$rc" -eq 0 ]; then iresult=FINISHED; else iresult="QEMU_ENDED_$rc"; fi; break; fi
	if [ $(( el / 300 )) -ge "$n" ]; then shot "$(printf 'install-%05ds' "$el")"; n=$(( el / 300 + 1 )); fi
	if [ "$el" -ge "$ITIMEOUT" ]; then shot install-timeout; iresult=TIMEOUT; break; fi
done
R "INSTALL_RESULT=$iresult"; R "INSTALL_SECONDS=$(( $(date +%s) - t0 ))"
log "phase 1: $iresult after $(( $(date +%s) - t0 ))s"
if [ "$iresult" != FINISHED ]; then
	python3 "$HERE/lib/hmp.py" "$MON" quit >/dev/null 2>&1 || true; exit 1
fi
fi

# --- phase 2: boot the installed disk ----------------------------------------------------
log "phase 2: booting the installed disk (timeout ${BTIMEOUT}s)"
DEMO_JSON="$WORK/demo.json"
python3 - "$HERE/lib/install-demo.sh" "$DEMO_JSON" "$BTIMEOUT" <<'PY'
import json, sys
demo, out, tmo = sys.argv[1], sys.argv[2], int(sys.argv[3])
cmds = [l.rstrip("\n") for l in open(demo, encoding="utf-8")
        if l.strip() and not l.lstrip().startswith("#")]
steps = [
    {"mark": "boot"},
    {"expect": r"(?i)please unlock disk|enter passphrase", "timeout": tmo},
    {"mark": "luks prompt"}, {"sleep": 2}, {"send_secret_env": "OSINT_TEST_LUKSPW"},
    {"expect": r"OSINT-SELFTEST: (PASS|FAIL) [0-9]+/[0-9]+", "timeout": tmo},
    {"mark": "selftest summary"},
    {"sleep": 20}, {"send": "\n"},
    {"expect": r"login: ?$|login: ", "timeout": 600}, {"send": "osint\n"},
    {"expect": r"Password: ?", "timeout": 120}, {"sleep": 2},  # login drops what is typed before it switched the echo off
    {"send_secret_env": "OSINT_TEST_USERPW"},
    {"sleep": 8}, {"send": "echo SHELL-READY-$((40+2))\n"},
    {"expect": r"SHELL-READY-42", "timeout": 300}, {"mark": "logged in"},
]
for i, c in enumerate(cmds):
    steps += [{"send": f"echo; echo '>>> {c.replace(chr(39), '')}'; {c}; echo DEMO-STEP-{i}-DONE-$((0+1))\n"},
              {"expect": f"DEMO-STEP-{i}-DONE-1", "timeout": 900}]
steps += [{"mark": "demo done"}, {"send": "exit\n"}, {"sleep": 3}]
json.dump(steps, open(out, "w"))
PY
"${BASE[@]}" -serial "unix:$SER,server=on,wait=off" & QPID=$!
t0=$(date +%s)
: >"$OUTDIR/serial-boot.log"
drv=0
python3 "$HERE/lib/serial_drive.py" "$SER" "$OUTDIR/serial-boot.log" "$DEMO_JSON" >"$OUTDIR/drive.log" 2>&1 || drv=$?
R "BOOT_DRIVE_EXIT=$drv"; R "BOOT_SECONDS=$(( $(date +%s) - t0 ))"
sum="$(grep -aoE 'OSINT-SELFTEST: (PASS|FAIL) [0-9]+/[0-9]+' "$OUTDIR/serial-boot.log" | head -1 || true)"  # the boot run; later lines are the demo's osint doctor
R "SELFTEST=$sum"
shot installed-screen
# graphical login screen (lightdm) is on tty7; the serial session above did not touch it
python3 "$HERE/lib/hmp.py" "$MON" system_powerdown >/dev/null 2>&1 || true
for _ in $(seq 1 24); do kill -0 "$QPID" 2>/dev/null || break; sleep 5; done
# never leave the secrets in a log: they were only typed, but scrub defensively
for f in "$OUTDIR"/*.log; do
	sed -i -e "s/${OSINT_TEST_USERPW}/<user-password>/g" -e "s/${OSINT_TEST_LUKSPW}/<disk-passphrase>/g" "$f"
done
log "result: install=$iresult selftest=${sum:-none} drive=$drv"
case "$sum" in "OSINT-SELFTEST: PASS"*) [ "$drv" -eq 0 ] && exit 0 ;; esac
exit 1
