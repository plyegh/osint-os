#!/bin/bash
# Tor modes really work: verification boots only (osint.selftest=1), because this switches the
# network mode for a moment. Offline-safe: Tor only has to run and listen, not to reach the network.
# 0.2.0 and 0.3.0 shipped with a Tor that could never start and with "tor on" failing open.
# timeout: 900
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

needs_root osint.tor_strict_works || exit 0
if ! selftest_boot; then
	skip osint.tor_strict_works "changes the network mode: only checked in verification boots"
	skip osint.tor_fail_closed "changes the network mode: only checked in verification boots"
	exit 0
fi
N=/usr/lib/osint-os/osint-net
TD=tor@default.service
mode() { head -c 16 /run/osint-os/net-mode 2>/dev/null | tr -cd 'a-z-'; }
filter() { nft list chain inet osint mode_policy 2>/dev/null | grep -q '"tor-strict"'; }
# blocks <when>: real packets are refused (lib.sh); without a route nothing can be said
probed=0
blocks() {
	local rc=0
	strict_probe || rc=$?
	case "$rc" in 0) probed=1 ;; 1) bad+=("$1: ${STRICT_DETAIL}") ;; esac
}
socks() { ss -H -ltn | awk '$4 == "127.0.0.1:9050" { f = 1 } END { exit !f }'; }
last() { printf '%s' "$1" | tail -n1 | cut -c1-200; }
before="$(mode)"

# ---- 1. Tor cannot start: nothing may open -------------------------------------------------
bad=()
systemctl stop tor.service "$TD" 2>/dev/null
systemctl mask --runtime "$TD" >/dev/null 2>&1
"$N" tor on >/dev/null 2>&1 && bad+=("'tor on' reports success without Tor")
[ "$(mode)" = "$before" ] || bad+=("failed 'tor on' changed the mode to $(mode)")
"$N" tor strict >/dev/null 2>&1 && bad+=("'tor strict' reports success without Tor")
{ [ "$(mode)" = tor-strict ] && filter; } || bad+=("failed 'tor strict' left mode $(mode) without the filter")
"$N" tor on >/dev/null 2>&1
{ [ "$(mode)" = tor-strict ] && filter; } || bad+=("failed 'tor on' removed the strict filter")
blocks "strict without Tor"
systemctl reload nftables.service 2>/dev/null
filter || bad+=("a firewall reload removed the strict filter")
systemctl restart nftables.service 2>/dev/null
filter || bad+=("a firewall restart removed the strict filter")
blocks "after a firewall restart"
systemctl unmask --runtime "$TD" >/dev/null 2>&1
systemctl daemon-reload
if [ "${#bad[@]}" -eq 0 ] && [ "$probed" = 0 ]; then
	skip osint.tor_fail_closed "blocking not checked: ${STRICT_DETAIL}"
elif [ "${#bad[@]}" -eq 0 ]; then
	pass osint.tor_fail_closed "with Tor broken: 'tor on' changes nothing, strict stays strict and refuses UDP and TCP"
else
	fail osint.tor_fail_closed "$(IFS=';'; echo "${bad[*]}")"
fi

# ---- 2. Tor works --------------------------------------------------------------------------
bad=()
out="$("$N" tor strict 2>&1)" || bad+=("tor strict failed: $(last "$out")")
systemctl is-active --quiet "$TD" || bad+=("$TD not active")
socks || bad+=("SOCKS port not listening")
{ [ "$(mode)" = tor-strict ] && filter; } || bad+=("mode $(mode), filter missing")
blocks "strict with Tor"
out="$("$N" tor on 2>&1)" || bad+=("tor on failed: $(last "$out")")
{ [ "$(mode)" = tor ] && ! filter && socks; } || bad+=("tor on: wrong state")
out="$("$N" tor off 2>&1)" || bad+=("tor off failed: $(last "$out")")
{ [ "$(mode)" = direct ] && ! filter && ! socks; } || bad+=("tor off: wrong state")
case "$before" in
	tor) "$N" tor on >/dev/null 2>&1 ;;
	tor-strict) "$N" tor strict >/dev/null 2>&1 ;;
esac
[ "$(mode)" = "$before" ] || bad+=("mode before the test ($before) not restored")
if [ "${#bad[@]}" -eq 0 ]; then
	pass osint.tor_strict_works "strict, on and off work; Tor listens on 127.0.0.1:9050"
else
	fail osint.tor_strict_works "$(IFS=';'; echo "${bad[*]}")"
fi
