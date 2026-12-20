#!/bin/bash
# OSINT OS runtime pieces: engine CLI, osint-net, network-mode state.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

if command -v osint >/dev/null 2>&1; then
	if v="$(timeout 20 osint --version 2>&1 | head -n1)"; then
		pass osint.cli "$v"
	else
		fail osint.cli "osint --version failed: $v"
	fi
else
	warn osint.cli "osint CLI not installed"
fi

N=/usr/lib/osint-os/osint-net
if [ -x "$N" ] && [ "$(stat -c '%a %U' "$N")" = "755 root" ]; then
	pass osint.net_tool "$N 0755 root"
else
	fail osint.net_tool "$N missing or wrong permissions"
fi
case "$(head -c 16 /run/osint-os/net-mode 2>/dev/null | tr -cd '[:lower:]')" in
	direct|tor) pass osint.net_mode "$(tr -cd '[:lower:]' </run/osint-os/net-mode)" ;;
	*) fail osint.net_mode "/run/osint-os/net-mode missing or invalid" ;;
esac

# Weekly security watch (HARDENING #42): timer enabled, service unit sandboxed.
st="$(unit_enabled_state osint-secwatch.timer)"
case "$st" in
	enabled|enabled-runtime) pass osint.secwatch_timer "osint-secwatch.timer ${st}" ;;
	*) fail osint.secwatch_timer "osint-secwatch.timer ${st} (expected enabled)" ;;
esac
if [ "$(systemctl show -p DynamicUser --value osint-secwatch.service 2>/dev/null)" = "yes" ]; then
	pass osint.secwatch_sandbox "runs as a DynamicUser"
else
	fail osint.secwatch_sandbox "osint-secwatch.service is not sandboxed as a DynamicUser"
fi
