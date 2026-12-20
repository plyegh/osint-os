#!/bin/bash
# OSINT OS interactive live session for demos / manual QA (role 13).
#
#   verify/live-session.sh start ISO [DIR]   boot the shipped default live entry (+ serial console
#                                           and osint.selftest=1) in the background; QEMU HMP socket
#                                           DIR/hmp.sock, serial log DIR/serial.log
#   verify/live-session.sh stop [DIR]        ACPI power-off, then kill
# Drive it with verify/lib/hmp.py (--png DIR/hmp.sock shot.png) and verify/lib/hmp_type.py.
# TCG, 2 vCPU / 4096 MB, user-mode NAT, nothing inbound.
set -euo pipefail
HERE="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
die() { echo "live-session: $*" >&2; exit 2; }
cmd="${1:-}"
case "$cmd" in
start)
	ISO="${2:-}"; DIR="${3:-/tmp/verify/live-session}"
	[ -f "$ISO" ] || die "usage: live-session.sh start ISO [DIR]"
	pgrep -f "^qemu-system-x86_64 " >/dev/null && die "another qemu-system-x86_64 is running"
	rm -rf "$DIR"; mkdir -p "$DIR"
	xorriso -osirrox on -indev "$ISO" -extract /live/vmlinuz "$DIR/vmlinuz" \
		-extract /live/initrd.img "$DIR/initrd.img" -extract /isolinux/live.cfg "$DIR/live.cfg" >/dev/null 2>&1 \
		|| die "cannot extract kernel/initrd"
	APPEND="$(awk '/^label live-amd64$/{f=1;next} /^label /{f=0} f && $1=="append"{ $1=""; sub(/^ /,""); print; exit }' "$DIR/live.cfg")"
	[ -n "$APPEND" ] || die "no live-amd64 entry"
	# shellcheck disable=SC2054  # commas are QEMU option syntax
	setsid qemu-system-x86_64 -name osint-live-session -machine pc -accel tcg,thread=multi -cpu max \
		-smp 2 -m 4096 -vga std -display none -monitor "unix:$DIR/hmp.sock,server,nowait" \
		-serial "file:$DIR/serial.log" -nic user,model=virtio-net-pci \
		-drive "file=$ISO,media=cdrom,readonly=on,if=ide,index=2" -no-reboot \
		-kernel "$DIR/vmlinuz" -initrd "$DIR/initrd.img" \
		-append "$APPEND console=ttyS0,115200 console=tty0 osint.selftest=1" \
		>"$DIR/qemu.log" 2>&1 < /dev/null &
	echo $! >"$DIR/qemu.pid"
	echo "started pid $(cat "$DIR/qemu.pid"); HMP $DIR/hmp.sock"
	;;
stop)
	DIR="${2:-/tmp/verify/live-session}"
	[ -f "$DIR/qemu.pid" ] || die "no session in $DIR"
	pid="$(cat "$DIR/qemu.pid")"
	python3 "$HERE/lib/hmp.py" "$DIR/hmp.sock" system_powerdown >/dev/null 2>&1 || true
	for _ in $(seq 1 24); do kill -0 "$pid" 2>/dev/null || break; sleep 5; done
	kill "$pid" 2>/dev/null || true
	rm -f "$DIR/qemu.pid"
	;;
*) die "usage: live-session.sh start ISO [DIR] | stop [DIR]" ;;
esac
