#!/bin/bash
# Network-facing services masked / inactive; Tor not started at boot.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

if systemctl is-active --quiet ssh.service 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null; then
	fail service.sshd "sshd is active"
else
	st="$(unit_enabled_state ssh.service)"
	if [ "$st" = unknown ]; then warn service.sshd "systemctl gives no answer"; else pass service.sshd "inactive (${st})"; fi
fi

for u in ssh.service ssh.socket xrdp.service xrdp-sesman.service avahi-daemon.service avahi-daemon.socket \
	cups.service cups.socket cups.path cups-browsed.service bluetooth.service ModemManager.service \
	rpcbind.service rpcbind.socket pcscd.socket pcscd.service nfs-client.target uuidd.socket uuidd.service; do
	id="service.${u}"
	if systemctl is-active --quiet "$u" 2>/dev/null; then
		fail "$id" "active"
		continue
	fi
	st="$(unit_enabled_state "$u")"
	case "$st" in
		masked|masked-runtime) pass "$id" "masked" ;;
		not-found) pass "$id" "not installed" ;;
		*) warn "$id" "inactive but not masked (${st})" ;;
	esac
done

st="$(unit_enabled_state tor.service)"
case "$st" in
	disabled|static|indirect|masked*) pass service.tor "not started at boot (${st})" ;;
	enabled|enabled-runtime) warn service.tor "tor.service enabled at boot (expected: started on demand by osint-net)" ;;
	*) warn service.tor "tor.service: ${st} (expected: installed, disabled)" ;;
esac

st="$(unit_enabled_state osint-net-boot.service) $(unit_enabled_state osint-net-resume.service)"
if [ "$st" = "enabled enabled" ]; then
	pass service.net_mode "network mode restored at boot"
else
	fail service.net_mode "osint-net-boot / osint-net-resume: ${st} (expected enabled)"
fi
st="$(unit_enabled_state osint-selftest-report.timer) $(unit_enabled_state osint-selftest-login.service)"
if [ "$st" = "enabled enabled" ]; then
	pass service.selftest_report "root self-test after every boot and every login"
else
	fail service.selftest_report "osint-selftest-report.timer, osint-selftest-login.service: ${st} (expected enabled)"
fi

# Packages left out of the image (the list of hook 0905 and of the build's final check); a dependency of a
# later update may bring one back. What an update left on an older system on purpose is told, not a fault.
LIST=/usr/lib/osint-os/removed-packages.txt
mapfile -t forbidden < <(sed -n 's/^forbid //p' "$LIST" 2>/dev/null)
back=() kept=()
for p in "${forbidden[@]}"; do
	case "$(dpkg-query -W -f='${db:Status-Status} ' "$p" 2>/dev/null)" in ""|"not-installed "|"config-files ") continue ;; esac
	if why="$(kept_reason "$p")"; then kept+=("$p ($why)"); else back+=("$p"); fi
done
if [ -e "$KEPT" ] && ! updated_system; then warn packages.kept_list "$KEPT was changed by somebody and does not count"; fi
if [ "${#forbidden[@]}" -eq 0 ]; then
	fail packages.forbidden "$LIST missing or empty"
elif ! installed dpkg; then
	fail packages.forbidden "the list of installed packages cannot be read"
elif [ "${#back[@]}" -eq 0 ] && [ "${#kept[@]}" -gt 0 ]; then
	pass packages.forbidden "none of ${#forbidden[@]} came back"
	info packages.kept "the update left these, because something here uses them: ${kept[*]}. Not needed any more? sudo apt purge NAME"
elif [ "${#back[@]}" -eq 0 ]; then
	pass packages.forbidden "none of ${#forbidden[@]} servers, privileged helpers and legacy tools that OSINT OS leaves out"
else
	fail packages.forbidden "installed again: ${back[*]} (reasons: $LIST; remove: sudo apt purge NAME)"
fi

# Inert daemons / generators that must not start at boot (HARDENING #35): rsync/saned SysV
# links, Kali's ssh host-key generator (sshd is masked), exim4 (purged).
for u in rsync.service saned.service saned.socket regenerate-ssh-host-keys.service exim4.service; do
	id="service.${u}"
	if systemctl is-active --quiet "$u" 2>/dev/null; then
		fail "$id" "active"
		continue
	fi
	st="$(unit_enabled_state "$u")"
	case "$st" in
		disabled|masked*|not-found) pass "$id" "not started at boot (${st})" ;;
		static|indirect|generated|transient) pass "$id" "not started at boot by itself (${st})" ;;
		*) fail "$id" "can start by itself (${st})" ;;
	esac
done
