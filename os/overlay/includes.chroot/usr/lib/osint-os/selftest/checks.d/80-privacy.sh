#!/bin/bash
# NetworkManager MAC randomisation / IPv6 privacy, journald volatile, VM host-integration off.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

NM=/etc/NetworkManager/conf.d/90-osint-privacy.conf
for kv in wifi.scan-rand-mac-address=yes wifi.cloned-mac-address=random ethernet.cloned-mac-address=stable \
	ipv6.ip6-privacy=2 ipv4.dhcp-send-hostname=0 ipv6.dhcp-send-hostname=0; do
	if grep -qx "$kv" "$NM" 2>/dev/null; then pass "privacy.nm.${kv%%=*}" "${kv#*=}"; else fail "privacy.nm.${kv%%=*}" "missing in $NM"; fi
done

# debsecan's own daily job contacts the Debian tracker whatever the network mode is.
if [ -e /etc/cron.d/debsecan ]; then
	fail privacy.no_debsecan_cron "/etc/cron.d/debsecan present (downloads outside the network mode)"
else
	pass privacy.no_debsecan_cron "no debsecan cron job (replaced by osint-secwatch)"
fi
# NTP is direct UDP: only in direct mode.
mode="$(head -c 16 /run/osint-os/net-mode 2>/dev/null | tr -cd 'a-z-')"
clock="$(systemctl is-active systemd-timesyncd.service 2>/dev/null)" || true
if ! grep -qx 'ExecCondition=/usr/bin/grep -qx direct /run/osint-os/net-mode' \
	/etc/systemd/system/systemd-timesyncd.service.d/osint-net-mode.conf 2>/dev/null; then
	fail privacy.timesync_mode "systemd-timesyncd is not limited to direct mode"
elif [ "$mode" != direct ] && [ "$clock" = active ]; then
	fail privacy.timesync_mode "NTP runs in mode '${mode:-unknown}'"
else
	pass privacy.timesync_mode "mode ${mode:-unknown}, clock sync ${clock:-unknown}"
fi

# Traces of target names on disk: shell history, file-name database, recent files.
miss=()
grep -qs "HISTORY_IGNORE='(osint|osint \*)'" /etc/zsh/zshrc || miss+=("zsh history")
grep -qs "^PRUNEPATHS=.*[\" ]/home[\" ]" /etc/updatedb.conf || [ ! -e /etc/updatedb.conf ] || miss+=("locate database of /home")
grep -qsx 'gtk-recent-files-enabled=0' /etc/gtk-3.0/settings.ini || miss+=("recent files")
if [ "${#miss[@]}" -eq 0 ]; then
	pass privacy.traces "osint commands, /home file names and recent files are not recorded"
else
	warn privacy.traces "still recorded: ${miss[*]}"
fi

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
if ! pgrep -x systemd >/dev/null 2>&1; then
	for i in vbox_clipboard vmware_user spice_vdagent; do fail "vm.$i" "pgrep does not work"; done
	exit 0
fi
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
