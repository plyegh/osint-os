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
