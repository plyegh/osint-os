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
	for i in vbox_clipboard vmware_user spice_vdagent clipboard_units; do fail "vm.$i" "pgrep does not work"; done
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
# SPICE (UTM, virt-manager; HARDENING #30): off as shipped, the user may turn it on (osint-clipboard). On is a choice, so
# not a FAIL, but it is said each time. Running without that choice is a FAIL.
run=()
if pgrep -x spice-vdagentd >/dev/null 2>&1; then run+=("daemon"); fi
if pgrep -x spice-vdagent >/dev/null 2>&1; then run+=("agent of the session"); fi
st="$(unit_enabled_state osint-clipboard.service)"
case "$st" in
	enabled)
		if [ ! -e /dev/virtio-ports/com.redhat.spice.0 ]; then
			warn vm.spice_vdagent "clipboard sharing is turned on here, but the VM offers no port for it (nothing is shared)"
		else
			warn vm.spice_vdagent "clipboard sharing with the host is ON by your choice (running: ${run[*]:-nothing}): programs here read what you copy there; off: menu Clipboard sharing"
		fi ;;
	disabled|masked)
		if [ "${#run[@]}" -eq 0 ]; then
			pass vm.spice_vdagent "off: the clipboard is not shared with the host"
		else
			fail vm.spice_vdagent "running although clipboard sharing is off: ${run[*]}"
		fi ;;
	*) fail vm.spice_vdagent "state of osint-clipboard.service: ${st} (running: ${run[*]:-nothing})" ;;
esac
# The package has no way left to start itself, and our own two are as shipped (hook 0930, dpkg.cfg.d/osint-os).
bad=()
for u in system/spice-vdagent.service system/spice-vdagentd.service system/spice-vdagentd.socket user/spice-vdagent.service; do
	[ "$(readlink "/etc/systemd/$u")" = /dev/null ] || bad+=("$u not masked")
done
for f in /etc/init.d/spice-vdagent /etc/xdg/autostart/spice-vdagent.desktop /usr/share/gdm/greeter/autostart/spice-vdagent.desktop \
	/usr/lib/udev/rules.d/70-spice-vdagentd.rules /usr/lib/systemd/user/graphical-session.target.wants/spice-vdagent.service; do
	[ ! -e "$f" ] || bad+=("$f present")
done
now="$(systemctl show osint-clipboard.service 2>/dev/null)"
grep -qx 'FragmentPath=/etc/systemd/system/osint-clipboard.service' <<<"$now" || bad+=("unit not from /etc/systemd/system")
if grep -q '^DropInPaths=.' <<<"$now"; then bad+=("unit changed by a drop-in"); fi
grep -q '^ExecStart=.*argv\[\]=/usr/sbin/spice-vdagentd -x ;' <<<"$now" || bad+=("unit starts something else")
grep -qx 'AppArmorProfile=osint-vdagentd' <<<"$now" || bad+=("unit without its AppArmor profile")
grep -qsx 'Exec=/usr/lib/osint-os/clipboard-share agent' /etc/xdg/autostart/osint-clipboard.desktop || bad+=("autostart entry changed")
# files from the host are refused, and the profile is not optional
grep -qsF 'aa-exec -p osint-vdagent -- /usr/bin/spice-vdagent -x -f xdg-download -o 0 ' /usr/lib/osint-os/clipboard-share || bad+=("clipboard-share changed")
for f in /etc/systemd/system/osint-clipboard.service /usr/lib/osint-os/osint-clipboard /usr/lib/osint-os/clipboard-share /usr/lib/osint-os/clipboard-lib.sh; do
	case "$(stat -c '%U %G %a' "$f" 2>/dev/null)" in "root root 755"|"root root 644") ;; *) bad+=("$f: owner or mode") ;; esac
done
if [ "${#bad[@]}" -eq 0 ]; then
	pass vm.clipboard_units "spice-vdagent cannot start itself; no files from the host"
else
	fail vm.clipboard_units "$(IFS=';'; echo "${bad[*]}")"
fi
