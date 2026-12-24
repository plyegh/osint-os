#!/bin/bash
# Network-facing services masked / inactive; Tor not started at boot.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

if systemctl is-active --quiet ssh.service 2>/dev/null || systemctl is-active --quiet ssh.socket 2>/dev/null; then
	fail service.sshd "sshd is active"
else
	pass service.sshd "inactive ($(unit_enabled_state ssh.service))"
fi

for u in ssh.service ssh.socket xrdp.service xrdp-sesman.service avahi-daemon.service avahi-daemon.socket \
	cups.service cups.socket cups.path cups-browsed.service bluetooth.service ModemManager.service \
	rpcbind.service rpcbind.socket pcscd.socket pcscd.service nfs-client.target; do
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
	enabled|enabled-runtime) warn service.tor "tor.service enabled at boot (expected: started on demand by osint-net)" ;;
	*) pass service.tor "not started at boot (${st})" ;;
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

# Packages removed from the image (hook 0905); a dependency of a later update may bring one back.
back=()
for p in openssh-server tnftp inetutils-telnet netcat-traditional nfs-common rpcbind avahi-daemon ipp-usb \
	sane-utils bluez pcscd opensc usbmuxd parole haveged lynis openconnect strongswan-starter \
	network-manager-l2tp network-manager-pptp exim4-base; do
	[ "$(dpkg-query -W -f='${db:Status-Abbrev}' "$p" 2>/dev/null)" != "ii " ] || back+=("$p")
done
if [ "${#back[@]}" -eq 0 ]; then
	pass packages.forbidden "no unneeded servers, printers, smart-card or legacy tools"
else
	warn packages.forbidden "installed again: ${back[*]}"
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
		enabled|enabled-runtime|static-enabled) fail "$id" "enabled at boot (${st})" ;;
		*) pass "$id" "not started at boot (${st})" ;;
	esac
done
