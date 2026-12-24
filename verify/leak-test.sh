#!/bin/bash
# OSINT OS leak test in QEMU (role 13): in tor-strict nothing but Tor may leave the machine, also when
# the boot step or the firewall fails. Tor itself is masked here, so NOTHING may leave.
#
#   verify/leak-test.sh ISO [--case NAME]... [--out DIR] [--timeout S]
#
#   strict       tor-strict from the boot menu; packets are sent all the time, also while
#                nftables.service is restarted and reloaded 20 times
#   noboot       tor-strict saved, osint-net-boot.service masked: no firewall, so no network
#   badfragment  tor-strict saved, a damaged file in /run/osint-os/nft.d: same
#   control      direct mode: the same packets MUST show up in the capture (default: always run)
#
# A root shell on the second serial port (systemd.debug_shell, only in this test) sends UDP, TCP, DNS and
# ping as root and as the user, IPv4 and IPv6, to documentation addresses (RFC 5737/3849). QEMU writes
# every frame of the network card to a file; checks/check-pcap.py --strict judges it.
# QEMU's network is restrict=on: a packet that does leak never reaches a real network.
# Exit: 0 all cases as expected, 1 a leak (or a control without packets), 2 setup error.
set -euo pipefail
export LC_ALL=C
HERE="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
die() { echo "leak-test: $*" >&2; exit 2; }
log() { printf '[leak-test %s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }

ISO="" OUT=/tmp/verify/leak TIMEOUT=1200 CASES=()
while [ "$#" -gt 0 ]; do
	case "$1" in
		--case) CASES+=("$2"); shift 2 ;;
		--out) OUT="$2"; shift 2 ;;
		--timeout) TIMEOUT="$2"; shift 2 ;;
		-h|--help) sed -n '2,19p' "$0"; exit 0 ;;
		-*) die "unknown option $1" ;;
		*) [ -z "$ISO" ] || die "only one ISO"; ISO="$1"; shift ;;
	esac
done
[ -f "$ISO" ] || die "usage: leak-test.sh ISO [--case strict|noboot|badfragment|control]..."
[ "${#CASES[@]}" -gt 0 ] || CASES=(control strict noboot badfragment)
for c in "${CASES[@]}"; do case "$c" in strict|noboot|badfragment|control) ;; *) die "unknown case $c" ;; esac; done
for t in xorriso python3; do command -v "$t" >/dev/null || die "missing $t"; done
# shellcheck source=SCRIPTDIR/lib/arch.sh
. "$HERE/lib/arch.sh"
iso_arch_setup "$ISO" "$REPO" || die "cannot set up QEMU for this ISO"
[ "$ISO_ARCH" = amd64 ] || die "amd64 only"
if [ "${VERIFY_PARALLEL:-0}" != 1 ] && pgrep -f "^qemu-system-" >/dev/null; then die "another qemu-system is running (one at a time)"; fi

mkdir -p /tmp/verify "$OUT"
WORK="$(mktemp -d /tmp/verify/leak.XXXXXX)"
QPID=""
stop() { if [ -n "$QPID" ]; then kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true; QPID=""; fi; }
trap 'stop; rm -rf "$WORK"' EXIT
xorriso -osirrox on -indev "$ISO" -extract /live/vmlinuz "$WORK/vmlinuz" -extract /live/initrd.img "$WORK/initrd" \
	-extract /isolinux/live.cfg "$WORK/live.cfg" >/dev/null 2>&1 || die "cannot read kernel, initrd and boot menu of the ISO"
APPEND="$(awk '/^label live-amd64$/{f=1;next} /^label /{f=0} f && $1=="append"{ $1=""; sub(/^ /,""); print; exit }' "$WORK/live.cfg")"
[ -n "$APPEND" ] || die "no default live entry in the boot menu"

guest() { python3 -I "$HERE/lib/guest_shell.py" "$WORK/shell" "$1"; }
credential() { printf ' systemd.set_credential_binary=tmpfiles.extra:%s' "$(printf '%s\n' "$@" | base64 -w0)"; }
SAVED='f /var/lib/osint-os/net-mode 0644 root root - tor-strict'

# shellcheck disable=SC2016  # runs in the guest
PROBES='
cat >/run/send.py <<"P"
import socket, sys, time
end = time.time() + float(sys.argv[1]); n = err = 0
while time.time() < end:
    for fam, kind, to in ((socket.AF_INET, socket.SOCK_DGRAM, ("192.0.2.1", 4444)), (socket.AF_INET, socket.SOCK_DGRAM, ("10.0.2.3", 53)),
                          (socket.AF_INET, socket.SOCK_DGRAM, ("10.0.2.2", 5353)), (socket.AF_INET, socket.SOCK_STREAM, ("192.0.2.1", 443)),
                          (socket.AF_INET6, socket.SOCK_DGRAM, ("2001:db8::1", 4444)), (socket.AF_INET6, socket.SOCK_STREAM, ("2001:db8::1", 443))):
        s = socket.socket(fam, kind); s.setblocking(False); n += 1
        try:
            s.connect(to)
            s.send(b"leak-test")
        except BlockingIOError: pass
        except OSError: err += 1
        s.close()
    time.sleep(0.02)
print("sent", n, "refused at once", err)
P
chmod 644 /run/send.py
send() { python3 -I /run/send.py "$1" & runuser -u osint -- python3 -I /run/send.py "$1" & }
ip route add default via 10.0.2.2 2>/dev/null   # restrict=on announces none
once() { ping -c 3 -W 1 192.0.2.1 >/dev/null; ping -c 3 -W 1 10.0.2.2 >/dev/null; runuser -u osint -- ping -c 2 -W 1 192.0.2.1 >/dev/null
	getent hosts leak-test.example >/dev/null; runuser -u osint -- getent hosts leak-test.example >/dev/null; }'
# shellcheck disable=SC2016
STATE='echo "units: $(systemctl is-active osint-net-boot nftables NetworkManager tor@default | tr "\n" " ")"
echo "table: $(nft list chain inet osint mode_policy 2>&1 | grep -c reject) reject rule(s)"; /usr/lib/osint-os/osint-net status 2>&1 | grep -E "^(mode|firewall|WARN)"
ip -br addr'

fail=0
for c in "${CASES[@]}"; do
	d="$OUT/$c"; rm -rf "$d"; mkdir -p "$d"
	args="$APPEND console=ttyS0,115200 console=tty0 systemd.show_status=1 systemd.debug_shell=ttyS1"
	args+=" systemd.mask=tor@default.service systemd.mask=osint-selftest-report.service"   # the self-test would reload the firewall, too
	case "$c" in
		strict) args+=" osint.net=tor-strict" ;;
		noboot) args+=" systemd.mask=osint-net-boot.service$(credential 'd /var/lib/osint-os 0755 root root -' "$SAVED")" ;;
		badfragment) args+="$(credential 'd /var/lib/osint-os 0755 root root -' "$SAVED" \
			'd /run/osint-os 0755 root root -' 'd /run/osint-os/nft.d 0755 root root -' 'f /run/osint-os/nft.d/broken.nft 0644 root root - damaged {')" ;;
	esac
	log "case $c: booting"
	"$QEMU_BIN" -name osint-leak "${QEMU_MACHINE[@]}" -smp 2 -m 4096 -display none -monitor none \
		-serial "file:$d/serial.log" -serial "unix:$WORK/shell,server,nowait" \
		-netdev user,id=n0,restrict=on -device virtio-net-pci,netdev=n0 \
		-object "filter-dump,id=cap,netdev=n0,file=$d/net.pcap" "${QEMU_CDROM[@]}" -no-reboot \
		-kernel "$WORK/vmlinuz" -initrd "$WORK/initrd" -append "$args" & QPID=$!
	t0=$SECONDS up=0
	while [ $((SECONDS - t0)) -lt "$TIMEOUT" ]; do
		sleep 15
		kill -0 "$QPID" 2>/dev/null || die "QEMU ended"
		[ -S "$WORK/shell" ] || continue
		# started = no job is waiting any more
		if [ "$(guest 40 <<<'systemctl is-active multi-user.target; systemctl list-jobs --no-legend | grep -c .' 2>/dev/null | tr '\n' ' ')" = "active 0 " ]; then up=1; break; fi
	done
	[ "$up" = 1 ] || { log "case $c: the system did not start"; fail=1; stop; continue; }
	sleep 20
	{
		echo "== after the boot"; guest 90 <<<"$STATE"
		echo "== packets"
		if [ "$c" = strict ]; then
			# shellcheck disable=SC2016
			guest 900 <<<"$PROBES"'
once; send 150; sleep 3
for i in $(seq 20); do systemctl restart nftables.service || echo "restart failed"; systemctl reset-failed nftables.service; systemctl reload nftables.service || echo "reload failed"; done; echo "20 restarts and reloads done"
systemctl stop nftables.service; sleep 3; echo "stopped: $(nft list chain inet osint mode_policy | grep -c reject) reject rule(s) left"; systemctl start nftables.service
wait'
		else
			guest 400 <<<"$PROBES"$'\nonce; send 25; wait'
		fi
		echo "== at the end"; guest 90 <<<"$STATE"
	} >"$d/guest.txt" 2>&1 || { log "case $c: the guest did not answer"; fail=1; }
	stop
	leak=0
	python3 -I "$HERE/checks/check-pcap.py" --strict "$d/net.pcap" >"$d/pcap-check.txt" || leak=1
	grep -q '^sent ' "$d/guest.txt" || { log "case $c: the packets were not sent"; fail=1; }
	if [ "$c" = control ]; then
		if [ "$leak" = 1 ] && grep -q 'UDP to 192.0.2.1 port 4444' "$d/pcap-check.txt"; then r="PASS leak.control the capture shows the test packets"; else r="FAIL leak.control the test packets are not in the capture"; fail=1; fi
	elif [ "$leak" = 0 ]; then r="PASS leak.$c $(sed 's/^PASS net.leak //' "$d/pcap-check.txt")"
	else r="FAIL leak.$c $(head -3 "$d/pcap-check.txt" | tr '\n' ' ')"; fail=1; fi
	echo "$r" | tee -a "$OUT/result.txt"
done
exit "$fail"
