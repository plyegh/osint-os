#!/bin/sh
# OSINT OS easy install (role 3): choose the target disk for partman-auto.
# Runs inside the installer (busybox sh) as partman/early_command.
# Picks the first disk reported by list-devices that does NOT hold the install medium (the
# ISO written to a USB stick shows up as a disk). If no such disk exists, nothing is set and
# the installer asks. The installer still shows the chosen disk in the "Write the changes to
# disks?" question before anything is erased.
medium="$(awk '$2 == "/cdrom" { print $1; exit }' /proc/mounts 2>/dev/null)"
for d in $(list-devices disk 2>/dev/null); do
	case "$medium" in
		"$d"|"$d"[0-9]*|"$d"p[0-9]*) continue ;;
	esac
	debconf-set partman-auto/disk "$d"
	logger -t osint-pick-disk "target disk: $d (install medium: ${medium:-unknown})"
	exit 0
done
logger -t osint-pick-disk "no disk chosen automatically (install medium: ${medium:-unknown})"
exit 0
