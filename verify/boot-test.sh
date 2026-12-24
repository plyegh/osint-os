#!/bin/bash
# OSINT OS QEMU boot test (role 13).
#
#   verify/boot-test.sh ISO [--uefi] [--mode kernel|menu] [--timeout S] [--out DIR]
#                           [--interval S] [--settle S] [--mem MB] [--smp N] [--diag]
#
# --mode kernel (default): extracts live/vmlinuz + live/initrd.img from the ISO and boots them
#   with -kernel/-initrd and the ISO attached as a CD-ROM (so live-boot finds the medium). The
#   kernel command line is the *shipped* default live entry (isolinux/live.cfg "live-amd64"),
#   which must contain the hardening list from os/build.sh, plus
#   "console=ttyS0,115200 console=tty0 osint.selftest=1 systemd.show_status=1".
#   Waits for "OSINT-SELFTEST: PASS|FAIL n/m" on the serial log (or the timeout), screenshots
#   every --interval s, then keeps screenshotting every 30 s for up to --settle s until the
#   screen looks like a desktop (>= 30 % non-black pixels; heuristic, always review the PNG),
#   takes final.png and powers off via ACPI.
#   --diag adds systemd.journald.forward_to_console=1 (journal mirrored to the serial console;
#   diagnostic runs only — it changes output, not the boot target).
# --mode menu: boots the ISO itself through the firmware (SeaBIOS, or OVMF with --uefi) and
#   screenshots the boot menu (ISOLINUX / GRUB branding, proves the ISO is bootable).
#
# No KVM here: QEMU runs with TCG. Networking is user-mode NAT with NO hostfwd (nothing inbound).
# Outputs in --out (default /tmp/verify/boot-<mode>-<fw>): serial.log, shot-*.png, result.env.
# Exit: 0 selftest PASS (kernel) / menu screenshot taken (menu); 1 FAIL/timeout; 2 setup error.
set -euo pipefail
export LC_ALL=C

HERE="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
die() { echo "boot-test: $*" >&2; exit 2; }
log() { printf '[boot-test %s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }

ISO="" UEFI=0 MODE=kernel TIMEOUT=1800 OUTDIR="" INTERVAL=120 SETTLE=420 MEM=4096 SMP=2 DIAG=0
while [ "$#" -gt 0 ]; do
	case "$1" in
		--uefi) UEFI=1; shift ;;
		--mode) MODE="$2"; shift 2 ;;
		--timeout) TIMEOUT="$2"; shift 2 ;;
		--out) OUTDIR="$2"; shift 2 ;;
		--interval) INTERVAL="$2"; shift 2 ;;
		--settle) SETTLE="$2"; shift 2 ;;
		--mem) MEM="$2"; shift 2 ;;
		--smp) SMP="$2"; shift 2 ;;
		--diag) DIAG=1; shift ;;
		-h|--help) sed -n '2,20p' "$0"; exit 0 ;;
		-*) die "unknown option $1" ;;
		*) [ -z "$ISO" ] || die "only one ISO"; ISO="$1"; shift ;;
	esac
done
[ -n "$ISO" ] && [ -f "$ISO" ] || die "usage: boot-test.sh ISO [--uefi] [--mode kernel|menu] [--timeout S]"
case "$MODE" in kernel|menu) ;; *) die "--mode must be kernel or menu" ;; esac
[ "$MEM" -le 4096 ] && [ "$SMP" -le 2 ] || die "resource cap: at most 2 vCPUs / 4096 MB (build host is shared)"
for t in xorriso python3; do command -v "$t" >/dev/null || die "missing $t"; done
# shellcheck source=SCRIPTDIR/lib/arch.sh
. "$HERE/lib/arch.sh"
iso_arch_setup "$ISO" "$REPO" || die "cannot set up QEMU for this ISO"
[ "$ISO_ARCH" != arm64 ] || UEFI=1   # arm64 has no BIOS
if [ "${VERIFY_PARALLEL:-0}" != 1 ] && pgrep -f "^qemu-system-" >/dev/null; then die "another qemu-system is running (one at a time)"; fi

FW=bios; [ "$UEFI" -eq 1 ] && FW=uefi
OUTDIR="${OUTDIR:-/tmp/verify/boot-${MODE}-${FW}}"
rm -rf "$OUTDIR"; mkdir -p "$OUTDIR"
WORK="$(mktemp -d /tmp/verify/qemu.XXXXXX)"
MON="$WORK/hmp.sock"
SERIAL="$OUTDIR/serial.log"
QPID=""
cleanup() {
	if [ -n "$QPID" ] && kill -0 "$QPID" 2>/dev/null; then
		python3 "$HERE/lib/hmp.py" "$MON" quit >/dev/null 2>&1 || true
		sleep 2; kill "$QPID" 2>/dev/null || true; sleep 1; kill -9 "$QPID" 2>/dev/null || true
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT

NONBLACK=0
shot() { # shot NAME -> sets NONBLACK (0.000-1.000)
	local o
	if o="$(python3 "$HERE/lib/hmp.py" --png "$MON" "$OUTDIR/$1.png" 2>&1)"; then
		NONBLACK="${o##*nonblack=}"; log "screenshot $1.png nonblack=$NONBLACK"
	else NONBLACK=0; log "screenshot $1 failed"; fi
}

# shellcheck disable=SC2054  # commas are QEMU option syntax
QEMU=("$QEMU_BIN" -name osint-verify "${QEMU_MACHINE[@]}"
	-smp "$SMP" -m "$MEM" -display none
	-monitor "unix:$MON,server,nowait" -serial "file:$SERIAL"
	-netdev user,id=n0 -device virtio-net-pci,netdev=n0
	-object "filter-dump,id=cap,netdev=n0,file=$OUTDIR/net.pcap"
	"${QEMU_CDROM[@]}"
	-no-reboot)
if [ "$UEFI" -eq 1 ]; then
	CODE=$FW_CODE VARS=$FW_VARS
	[ -f "$CODE" ] && [ -f "$VARS" ] || die "UEFI firmware not found ($CODE)"
	cp "$VARS" "$WORK/vars.fd"
	QEMU+=(-drive "if=pflash,format=raw,unit=0,readonly=on,file=$CODE"
		-drive "if=pflash,format=raw,unit=1,file=$WORK/vars.fd")
fi

{
	echo "ISO=$ISO"; echo "MODE=$MODE"; echo "FW=$FW"; echo "ACCEL=tcg"; echo "SMP=$SMP"; echo "MEM=$MEM"
	echo "ARCH=$ISO_ARCH"; echo "QEMU_VERSION=$("$QEMU_BIN" --version | head -1)"
} >"$OUTDIR/result.env"

if [ "$MODE" = menu ]; then
	QEMU+=(-boot d)
	log "booting $FW firmware -> ISO boot menu"
	"${QEMU[@]}" & QPID=$!
	t0=$(date +%s)
	# ISOLINUX/GRUB menus have a timeout; screenshot early and again a bit later
	n=0
	for wait in 20 10 10 10; do
		sleep "$wait"; n=$((n + 1)); shot "menu-$n"
	done
	echo "MENU_SHOTS=$n" >>"$OUTDIR/result.env"
	echo "ELAPSED=$(( $(date +%s) - t0 ))" >>"$OUTDIR/result.env"
	python3 "$HERE/lib/hmp.py" "$MON" "info status" >"$OUTDIR/monitor-status.txt" 2>&1 || true
	exit 0
fi

# --- kernel mode ---------------------------------------------------------------------------
EX="$WORK/iso"; mkdir -p "$EX"
xorriso -osirrox on -indev "$ISO" -extract /boot/grub/grub.cfg "$EX/grub.cfg" >/dev/null 2>&1 || die "no grub.cfg in ISO"
KPATH=/live/vmlinuz IPATH=/live/initrd.img
if [ "$ISO_ARCH" = arm64 ]; then   # versioned names, no ISOLINUX copy: take those of the default entry
	KPATH="$(awk '$1=="linux" && $2 ~ "^/live/" {print $2; exit}' "$EX/grub.cfg")"
	IPATH="$(awk '$1=="initrd" && $2 ~ "^/live/" {print $2; exit}' "$EX/grub.cfg")"
fi
xorriso -osirrox on -indev "$ISO" -extract "$KPATH" "$EX/vmlinuz" -extract "$IPATH" "$EX/initrd.img" >/dev/null 2>&1 \
	|| die "cannot extract $KPATH / $IPATH from ISO"
if [ "$ISO_ARCH" = arm64 ]; then APPEND="$(grub_append "$EX/grub.cfg" '^/live/')"; else
xorriso -osirrox on -indev "$ISO" -extract /isolinux/live.cfg "$EX/live.cfg" >/dev/null 2>&1 || die "no isolinux/live.cfg"
APPEND="$(awk '/^label live-amd64$/{f=1;next} /^label /{f=0} f && $1=="append"{ $1=""; sub(/^ /,""); print; exit }' "$EX/live.cfg")"
fi
[ -n "$APPEND" ] || die "no default live entry in the boot menu"
# The shipped entry must carry every hardening parameter os/build.sh sets.
missing=""
for p in $HARDEN; do case " $APPEND " in *" $p "*) ;; *) missing+=" $p" ;; esac; done
echo "SHIPPED_APPEND=$APPEND" >>"$OUTDIR/result.env"
echo "HARDEN_MISSING=${missing# }" >>"$OUTDIR/result.env"
[ -z "$missing" ] || log "WARNING: shipped live entry lacks:$missing"
CMDLINE="$APPEND console=${SERIAL_TTY},115200 console=tty0 osint.selftest=1 systemd.show_status=1"
[ "$DIAG" -eq 0 ] || CMDLINE+=" systemd.journald.forward_to_console=1"
echo "CMDLINE=$CMDLINE" >>"$OUTDIR/result.env"
QEMU+=(-kernel "$EX/vmlinuz" -initrd "$EX/initrd.img" -append "$CMDLINE")

log "booting $FW direct-kernel (TCG, ${SMP} vCPU, ${MEM} MB), timeout ${TIMEOUT}s"
: >"$SERIAL"
"${QEMU[@]}" & QPID=$!
t0=$(date +%s)
next_shot=$((t0 + INTERVAL))
n=0 result="" t_selftest="" t_dm=""
while :; do
	sleep 5
	now=$(date +%s); el=$((now - t0))
	if ! kill -0 "$QPID" 2>/dev/null; then log "QEMU exited after ${el}s"; result=QEMU_EXITED; QPID=""; break; fi
	if [ -z "$t_dm" ] && grep -aqE 'Started (lightdm|gdm|sddm)\.service|Started .*[Dd]isplay [Mm]anager' "$SERIAL"; then
		t_dm=$el; log "display manager started at ${el}s"
	fi
	if grep -aqE '^OSINT-SELFTEST: (PASS|FAIL) [0-9]+/[0-9]+' "$SERIAL"; then
		t_selftest=$el
		result="$(grep -aoE '^OSINT-SELFTEST: (PASS|FAIL) [0-9]+/[0-9]+' "$SERIAL" | tail -1)"
		log "self-test summary at ${el}s: $result"
		break
	fi
	if [ "$now" -ge "$next_shot" ]; then
		n=$((n + 1)); shot "$(printf 'boot-%03ds' "$el")"; next_shot=$((now + INTERVAL))
	fi
	if [ "$el" -ge "$TIMEOUT" ]; then log "timeout after ${el}s"; result=TIMEOUT; break; fi
done
if [ -n "$QPID" ]; then
	# A slow run passes the screen saver's idle time (black display): input wakes it.
	wake() { python3 "$HERE/lib/hmp.py" "$MON" "sendkey shift" "mouse_move 40 40" >/dev/null 2>&1 || true; sleep 8; }
	wake; shot "at-selftest"
	log "waiting up to ${SETTLE}s for a desktop-like screen"
	ts=$(date +%s)
	while :; do
		awk -v n="$NONBLACK" 'BEGIN{exit !(n >= 0.30)}' && { t_desktop=$(( $(date +%s) - t0 )); break; }
		[ $(( $(date +%s) - ts )) -lt "$SETTLE" ] || break
		sleep 22; wake; shot "$(printf 'settle-%03ds' $(( $(date +%s) - t0 )))"
	done
	[ -n "${t_desktop:-}" ] && sleep 20  # let the panel/wallpaper finish drawing
	shot "final"
	echo "FINAL_NONBLACK=$NONBLACK" >>"$OUTDIR/result.env"
	python3 "$HERE/lib/hmp.py" "$MON" "info status" >"$OUTDIR/monitor-status.txt" 2>&1 || true
	python3 "$HERE/lib/hmp.py" "$MON" system_powerdown >/dev/null 2>&1 || true
	for _ in $(seq 1 24); do kill -0 "$QPID" 2>/dev/null || break; sleep 5; done
	kill -0 "$QPID" 2>/dev/null && echo "POWEROFF=forced" >>"$OUTDIR/result.env" || echo "POWEROFF=clean" >>"$OUTDIR/result.env"
fi
# What the guest told the network: no host name in DHCP (option 12) or DHCPv6 (audit M-2).
if [ -s "$OUTDIR/net.pcap" ]; then
	if python3 "$HERE/checks/check-pcap.py" "$OUTDIR/net.pcap" >"$OUTDIR/pcap-check.txt" 2>&1; then
		pcap_result=PASS
	else
		pcap_result=FAIL; log "network capture: $(grep '^FAIL' "$OUTDIR/pcap-check.txt" | head -3 | tr '\n' ' ')"
	fi
	rm -f "$OUTDIR/net.pcap"
else
	pcap_result=FAIL; log "network capture: missing or empty"
fi
{
	echo "RESULT=$result"
	echo "PCAP_CHECK=${pcap_result:-not run}"
	echo "T_DISPLAY_MANAGER_S=$t_dm"
	echo "T_SELFTEST_S=$t_selftest"
	echo "T_DESKTOP_LIKE_S=${t_desktop:-}"
	echo "ELAPSED_S=$(( $(date +%s) - t0 ))"
} >>"$OUTDIR/result.env"
[ "${pcap_result:-}" != FAIL ] || exit 1
case "$result" in "OSINT-SELFTEST: PASS"*) exit 0 ;; *) exit 1 ;; esac
