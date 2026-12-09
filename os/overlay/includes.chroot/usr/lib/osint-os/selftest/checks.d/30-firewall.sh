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
if chain_has mode_policy 'tor-strict'; then
	pass firewall.mode "tor-strict"
else
	pass firewall.mode "direct/tor (no strict egress filter)"
fi

# Nothing else may hook in with an accept-all policy (e.g. leftover iptables-nft tables).
others="$(nft list tables 2>/dev/null | grep -v '^table inet osint$' || true)"
if [ -n "$others" ]; then
	warn firewall.extra_tables "other tables loaded: $(echo "$others" | tr '\n' ' ')"
else
	pass firewall.extra_tables "only inet osint"
fi
