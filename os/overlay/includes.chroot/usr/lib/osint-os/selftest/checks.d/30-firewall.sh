#!/bin/bash
# nftables ruleset loaded: input/forward policy drop, metadata block, LAN egress default deny.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

if systemctl is-active --quiet nftables.service 2>/dev/null; then
	pass firewall.service "nftables.service active"
else
	fail firewall.service "nftables.service not active"
fi

needs_root firewall.ruleset || exit 0
if ! nft list table inet osint >/dev/null 2>&1; then
	fail firewall.ruleset "table 'inet osint' not loaded"
	exit 0
fi
pass firewall.ruleset "table inet osint loaded"

chain_has() { nft list chain inet osint "$1" 2>/dev/null | grep -q -- "$2"; }

if chain_has input 'hook input priority filter; policy drop;'; then
	pass firewall.input_policy "drop"
else
	fail firewall.input_policy "input chain policy is not drop"
fi
if chain_has forward 'hook forward priority filter; policy drop;'; then
	pass firewall.forward_policy "drop"
else
	fail firewall.forward_policy "forward chain policy is not drop"
fi
if chain_has output 'ip daddr 169.254.169.254 .*drop'; then
	pass firewall.metadata_block "169.254.169.254 dropped"
else
	fail firewall.metadata_block "no metadata endpoint drop rule"
fi
if chain_has lan_policy 'lan-deny4'; then
	pass firewall.lan_egress "deny"
else
	warn firewall.lan_egress "LAN egress currently ALLOWED (osint-net lan allow)"
fi
# M-2: static LAN ranges include multicast, 6to4 and NAT64-mapped private IPv4.
lan6="$(nft list set inet osint lan6 2>/dev/null | tr -d '\n\t ')"
lan4="$(nft list set inet osint lan4 2>/dev/null | tr -d '\n\t ')"
missing=()
for r in fc00::/7 fe80::/10 ff00::/8 2002::/16 64:ff9b:1::/48 64:ff9b::c0a8:0/112; do
	[[ "$lan6" == *"${r}"* ]] || missing+=("$r")
done
for r in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4; do
	[[ "$lan4" == *"${r}"* ]] || missing+=("$r")
done
if [ "${#missing[@]}" -eq 0 ]; then
	pass firewall.lan_ranges "RFC1918/CGNAT/link-local/ULA/multicast/6to4/NAT64-private in the deny sets"
else
	fail firewall.lan_ranges "missing from lan4/lan6: ${missing[*]}"
fi

# M-2: every address of a (non point-to-point) interface must lie in a LAN-deny set, so the
# on-link prefix (also global IPv6) is denied. Filled by lan-prefixes (NM dispatcher + timer).
if nft list set inet osint lan6_onlink >/dev/null 2>&1 && nft list set inet osint lan4_onlink >/dev/null 2>&1; then
	uncovered=()
	addrs="$(ip -o addr show 2>/dev/null)" && [ -n "$addrs" ] || uncovered+=("unknown: ip gives no addresses")      # lo always has one
	while read -r _ dev fam addr _; do
		dev="${dev%%@*}"
		[ "$dev" != lo ] || continue
		ip -o link show dev "$dev" 2>/dev/null | grep -q 'POINTOPOINT' && continue
		a="${addr%/*}"
		if [ "$fam" = inet6 ]; then
			nft get element inet osint lan6_onlink "{ $a }" >/dev/null 2>&1 \
				|| nft get element inet osint lan6 "{ $a }" >/dev/null 2>&1 || uncovered+=("$a")
		else
			nft get element inet osint lan4_onlink "{ $a }" >/dev/null 2>&1 \
				|| nft get element inet osint lan4 "{ $a }" >/dev/null 2>&1 || uncovered+=("$a")
		fi
	done < <(ip -o addr show scope global 2>/dev/null | awk '{ print $1, $2, $3, $4 }')
	if [ "${#uncovered[@]}" -eq 0 ]; then
		pass firewall.lan_onlink "on-link prefixes of all interfaces are denied"
	else
		fail firewall.lan_onlink "on-link prefix not in a LAN-deny set: ${uncovered[*]} (run /usr/lib/osint-os/lan-prefixes)"
	fi
else
	fail firewall.lan_onlink "sets lan4_onlink/lan6_onlink missing"
fi

# M-3: osint-ai's loopback restriction must come before the generic loopback accept.
out_rules="$(nft list chain inet osint output 2>/dev/null)"
ai_line="$(grep -n 'jump ai_loopback' <<<"$out_rules" | head -n1 | cut -d: -f1)"
lo_line="$(grep -n 'oif "lo" accept' <<<"$out_rules" | head -n1 | cut -d: -f1)"
if [ -n "$ai_line" ] && [ -n "$lo_line" ] && [ "$ai_line" -lt "$lo_line" ] \
	&& nft list chain inet osint ai_loopback 2>/dev/null | grep -q 'reject'; then
	pass firewall.ai_loopback "osint-ai: loopback only to the DNS stub (no Tor SOCKS / local services)"
else
	fail firewall.ai_loopback "osint-ai loopback rule missing or after 'oif lo accept'"
fi

# The AI rules must apply to osint-ai's own sockets only: a negated owner match inside ai_policy
# also rejected kernel packets (IPv6 neighbour discovery), i.e. broke IPv6.
if grep -Eq 'meta skuid ("osint-ai"|[0-9]+) jump ai_policy' <<<"$out_rules" \
	&& ! nft list chain inet osint ai_policy 2>/dev/null | grep -q 'skuid !='; then
	pass firewall.ai_policy_scope "egress limit applies to osint-ai only"
else
	fail firewall.ai_policy_scope "ai_policy is entered by packets of other owners"
fi

# Not only the comment of a rule: the chain must be entered, and in tor-strict it must end in a reject
# for everything and refuse real packets.
last_rule="$(nft list chain inet osint mode_policy 2>/dev/null | sed 's/^[[:space:]]*//' | grep -vE '^(table|chain|\}|$)' | tail -n1)"
if ! grep -qE '^[[:space:]]*jump mode_policy$' <<<"$out_rules"; then
	fail firewall.mode "the output chain does not use mode_policy: tor-strict could not block anything"
elif ! chain_has mode_policy 'tor-strict'; then
	pass firewall.mode "direct/tor (no strict egress filter)"
elif ! [[ "$last_rule" =~ ^counter\ packets\ [0-9]+\ bytes\ [0-9]+\ reject ]]; then
	fail firewall.mode "tor-strict does not end in a reject rule"
else
	rc=0
	strict_probe || rc=$?
	case "$rc" in
		0) pass firewall.mode "tor-strict: ${STRICT_DETAIL}" ;;
		2) pass firewall.mode "tor-strict: all but Tor rejected (rules read; not probed: ${STRICT_DETAIL})" ;;
		*) fail firewall.mode "tor-strict: ${STRICT_DETAIL}" ;;
	esac
fi
# The requested mode (net-mode, written by osint-net) must match the loaded filter: a reload of
# nftables.conf drops tor-strict; the nftables.service drop-in osint-reapply.conf restores it.
want="$(head -c 16 /run/osint-os/net-mode 2>/dev/null | tr -cd 'a-z-')"
if [ "$want" = tor-strict ] && ! chain_has mode_policy 'tor-strict'; then
	fail firewall.mode_consistent "net-mode is tor-strict but the firewall does not enforce it (run: sudo /usr/lib/osint-os/osint-net tor strict)"
elif [ -z "$want" ]; then
	fail firewall.mode_consistent "the requested mode is unknown (/run/osint-os/net-mode)"
elif [ "$want" != tor-strict ] && chain_has mode_policy 'tor-strict'; then
	warn firewall.mode_consistent "firewall is tor-strict but net-mode says '${want:-missing}'"
else
	pass firewall.mode_consistent "net-mode '${want:-missing}' matches the loaded filter"
fi
if nft list chain inet osint rpf 2>/dev/null | grep -Eq 'fib saddr \. mark \. iif (oif|check) (missing|0|eq 0).* drop'; then
	pass firewall.rpf "strict reverse-path filter (IPv4 and IPv6)"
else
	fail firewall.rpf "chain rpf missing or changed"
fi

# The mode saved for the next boot, and tor-strict as part of the ruleset itself (no open moment
# at boot or reload).
saved=direct
if [ -e /var/lib/osint-os/net-mode ]; then saved="$(head -c 16 /var/lib/osint-os/net-mode | tr -cd 'a-z-')"; fi
grep -qw 'osint\.net=tor-strict' /proc/cmdline && [ "$want" = tor-strict ] && saved=tor-strict
frag=no; [ ! -e /run/osint-os/nft.d/mode.nft ] || frag=yes
needfrag=no; [ "$want" != tor-strict ] || needfrag=yes
if [ "$saved" != "$want" ]; then
	fail firewall.mode_persist "mode is '${want:-missing}' but '${saved:-empty}' would be used after a restart"
elif [ "$frag" != "$needfrag" ] || ! grep -qxF 'include "/run/osint-os/nft.d/*.nft"' /etc/nftables.conf \
	|| ! systemctl is-active --quiet osint-net-boot.service 2>/dev/null; then
	fail firewall.mode_persist "the boot-time filter does not follow the mode (osint-net-boot.service / mode.nft)"
else
	pass firewall.mode_persist "'${want}' is kept over a restart and loaded before the network"
fi
D=/etc/systemd/system/nftables.service.d/osint-reapply.conf
if grep -qx 'ExecStartPost=/usr/lib/osint-os/osint-net reapply' "$D" 2>/dev/null \
	&& grep -qx 'ExecReload=/usr/lib/osint-os/osint-net reapply' "$D" \
	&& [ -z "$(systemctl show -p ExecStop --value nftables.service 2>/dev/null)" ]; then
	pass firewall.reapply_dropin "nftables start/reload re-applies the network mode, a restart never empties the ruleset"
else
	fail firewall.reapply_dropin "$D missing or changed: a reload drops tor-strict or a restart opens the network"
fi
# No firewall, no network: systemd's view of both units (drop-ins included).
req=" $(systemctl show -p Requires --value nftables.service 2>/dev/null) "
aft=" $(systemctl show -p After --value NetworkManager.service 2>/dev/null) "
pre="$(systemctl show -p ExecStartPre --value NetworkManager.service 2>/dev/null)"
if [[ "$req" == *" osint-net-boot.service "* && "$aft" == *" nftables.service "* \
	&& "$pre" == *"is-active --quiet nftables.service"* && "$pre" == *"nft list chain inet osint mode_policy"* ]]; then
	pass firewall.nm_guard "the network starts only with the firewall and the saved mode loaded"
else
	fail firewall.nm_guard "NetworkManager would start without a loaded firewall (drop-ins changed?)"
fi
# The same for interfaces in /etc/network/interfaces (ifupdown; none by default).
bad=()
for u in networking.service ifup@eth0.service; do
	st="$(systemctl show -p LoadState --value "$u" 2>/dev/null)"
	[ "$st" != masked ] || continue
	if [ "$st" != loaded ]; then
		if [ -e /usr/sbin/ifup ] || [ "$st" != not-found ]; then bad+=("$u (not checked: ${st:-no answer from systemctl})"); fi
		continue
	fi
	pre="$(systemctl show -p ExecStartPre --value "$u" 2>/dev/null)"
	[[ " $(systemctl show -p After --value "$u" 2>/dev/null) " == *" nftables.service "* \
		&& "$pre" == *"is-active --quiet nftables.service"* && "$pre" == *"nft list chain inet osint mode_policy"* ]] || bad+=("$u")
done
if [ "${#bad[@]}" -eq 0 ] && [ ! -e /usr/sbin/ifup ]; then
	pass firewall.ifupdown_guard "ifupdown is not installed"
elif [ "${#bad[@]}" -eq 0 ]; then
	pass firewall.ifupdown_guard "networking.service and ifup@.service start only with the firewall"
else
	fail firewall.ifupdown_guard "would start without a loaded firewall: ${bad[*]}"
fi

# Nothing else may hook in with an accept-all policy (e.g. leftover iptables-nft tables).
tables="$(nft list tables 2>/dev/null)"
others="$(grep -v '^table inet osint$' <<<"$tables" || true)"
if ! grep -qx 'table inet osint' <<<"$tables"; then
	fail firewall.extra_tables "the list of tables cannot be read"
elif [ -n "$others" ]; then
	warn firewall.extra_tables "other tables loaded: $(echo "$others" | tr '\n' ' ')"
else
	pass firewall.extra_tables "only inet osint"
fi
