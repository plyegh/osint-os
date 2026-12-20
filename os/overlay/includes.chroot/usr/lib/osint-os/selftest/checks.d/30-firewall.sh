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

if chain_has mode_policy 'tor-strict'; then
	pass firewall.mode "tor-strict"
else
	pass firewall.mode "direct/tor (no strict egress filter)"
fi
# The requested mode (net-mode, written by osint-net) must match the loaded filter: a reload of
# nftables.conf drops tor-strict; the nftables.service drop-in osint-reapply.conf restores it.
want="$(head -c 16 /run/osint-os/net-mode 2>/dev/null | tr -cd 'a-z-')"
if [ "$want" = tor-strict ] && ! chain_has mode_policy 'tor-strict'; then
	fail firewall.mode_consistent "net-mode is tor-strict but the firewall does not enforce it (run: sudo osint-net tor strict)"
elif [ "$want" != tor-strict ] && chain_has mode_policy 'tor-strict'; then
	warn firewall.mode_consistent "firewall is tor-strict but net-mode says '${want:-missing}'"
else
	pass firewall.mode_consistent "net-mode '${want:-missing}' matches the loaded filter"
fi
D=/etc/systemd/system/nftables.service.d/osint-reapply.conf
if grep -qx 'ExecStartPost=/usr/lib/osint-os/osint-net reapply' "$D" 2>/dev/null \
	&& grep -qx 'ExecReload=/usr/lib/osint-os/osint-net reapply' "$D"; then
	pass firewall.reapply_dropin "nftables start/reload re-applies the network mode"
else
	fail firewall.reapply_dropin "$D missing or changed: a ruleset reload silently drops tor-strict"
fi

# Nothing else may hook in with an accept-all policy (e.g. leftover iptables-nft tables).
others="$(nft list tables 2>/dev/null | grep -v '^table inet osint$' || true)"
if [ -n "$others" ]; then
	warn firewall.extra_tables "other tables loaded: $(echo "$others" | tr '\n' ' ')"
else
	pass firewall.extra_tables "only inet osint"
fi
