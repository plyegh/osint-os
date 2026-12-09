#!/bin/bash
# NetworkManager MAC randomisation / IPv6 privacy, journald volatile, VM host-integration off.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

NM=/etc/NetworkManager/conf.d/90-osint-privacy.conf
for kv in wifi.scan-rand-mac-address=yes wifi.cloned-mac-address=random ethernet.cloned-mac-address=stable \
	ipv6.ip6-privacy=2 ipv4.dhcp-send-hostname=false; do
	if grep -qx "$kv" "$NM" 2>/dev/null; then pass "privacy.nm.${kv%%=*}" "${kv#*=}"; else fail "privacy.nm.${kv%%=*}" "missing in $NM"; fi
done

J=/etc/systemd/journald.conf.d/90-osint.conf
if grep -qx 'Storage=volatile' "$J" 2>/dev/null && grep -qx 'ForwardToSyslog=no' "$J"; then
	pass privacy.journald "Storage=volatile, ForwardToSyslog=no"
else
	fail privacy.journald "journald drop-in missing"
fi
if [ -d /var/log/journal ] && [ -n "$(ls -A /var/log/journal 2>/dev/null)" ]; then
	warn privacy.journald_persistent "/var/log/journal has content"
fi

# Host <-> guest clipboard / drag-and-drop agents must not run (guidelines §8.2).
if pgrep -f 'VBoxClient.*(--clipboard|--draganddrop)' >/dev/null 2>&1; then
	fail vm.vbox_clipboard "VBoxClient clipboard/DnD running"
else
	pass vm.vbox_clipboard "not running"
fi
if pgrep -f 'vmtoolsd.*-n[[:space:]]*vmusr' >/dev/null 2>&1; then
	fail vm.vmware_user "vmtoolsd user agent (clipboard/DnD) running"
else
	pass vm.vmware_user "not running"
fi
if pgrep -x spice-vdagent >/dev/null 2>&1; then
	fail vm.spice_vdagent "spice-vdagent (clipboard) running"
else
	pass vm.spice_vdagent "not running"
fi
