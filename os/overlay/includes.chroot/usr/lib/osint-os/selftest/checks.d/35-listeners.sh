#!/bin/bash
# No listening TCP/UDP sockets except on loopback (DHCP client sockets tolerated).
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

if ! out="$(ss -H -lntu 2>/dev/null)"; then
	fail net.listeners "ss failed"
	exit 0
fi
bad=()
while read -r proto _state _rq _sq local _peer _rest; do
	[ -n "${local:-}" ] || continue
	port="${local##*:}"
	host="${local%:*}"
	iface=""
	if [[ "$host" == *%* ]]; then iface="${host##*%}"; host="${host%%%*}"; fi
	host="${host#[}"; host="${host%]}"
	case "$host" in
		127.*|::1|::ffff:127.*) continue ;;
	esac
	[ "$iface" = "lo" ] && continue
	# DHCPv4/DHCPv6 *client* sockets (input firewall only admits server replies).
	if [ "$proto" = udp ] && { [ "$port" = 68 ] || [ "$port" = 546 ]; }; then continue; fi
	bad+=("${proto}:${local}")
done <<<"$out"

if [ "${#bad[@]}" -eq 0 ]; then
	pass net.listeners "only loopback listeners"
else
	fail net.listeners "non-loopback listeners: ${bad[*]}"
fi
