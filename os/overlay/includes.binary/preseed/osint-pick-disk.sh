#!/bin/sh
# OSINT OS easy install (role 3): choose the target disk for partman-auto.
# Runs inside the installer (busybox sh, POSIX only) as partman/early_command.
# Picks the first disk reported by list-devices that does NOT hold the install medium:
#   * ISO written to a USB stick: /cdrom is a partition of that stick -> its disk is excluded
#   * ISO file on a disk (iso-scan / loop mount): /cdrom is /dev/loopN -> the disk holding the
#     backing file's file system is excluded
# Whenever the medium's disk cannot be determined with certainty (unknown device, nested loop,
# device-mapper/RAID), nothing is set and the installer asks. The installer still shows the
# chosen disk in the "Write the changes to disks?" question before anything is erased.

log() { logger -t osint-pick-disk "$*"; }

# Source device of the file system mounted exactly at $1 (/proc/mounts, first match).
mount_source() {
	while read -r src mnt _rest; do
		if [ "$mnt" = "$1" ]; then
			echo "$src"
			return 0
		fi
	done </proc/mounts
	return 1
}

# Source device of the mount that contains path $1 (longest mount point prefix, never "/").
mount_source_of_path() {
	best="" bestsrc=""
	while read -r src mnt _rest; do
		[ "$mnt" != / ] || continue
		case "$1" in
			"$mnt"/*)
				if [ "${#mnt}" -gt "${#best}" ]; then
					best=$mnt
					bestsrc=$src
				fi
				;;
		esac
	done </proc/mounts
	[ -n "$bestsrc" ] || return 1
	echo "$bestsrc"
}

# Whole disk (/dev/X) that holds block device $1; fails when unsure (not a plain block device,
# loop, device-mapper / md with slaves).
parent_disk() {
	n=${1#/dev/}
	case "$n" in
		'' | */* | loop*) return 1 ;;
	esac
	[ -e "/sys/class/block/$n" ] || return 1
	if [ -e "/sys/class/block/$n/partition" ]; then
		p=$(readlink -f "/sys/class/block/$n") || return 1
		p=${p%/*}
		n=${p##*/}
		[ -n "$n" ] && [ -e "/sys/class/block/$n" ] || return 1
	fi
	for s in "/sys/class/block/$n/slaves/"*; do
		[ -e "$s" ] && return 1
	done
	# sysfs writes "/" in device names as "!" (cciss!c0d0); list-devices prints /dev/cciss/c0d0.
	echo "/dev/$n" | tr '!' '/'
}

# Backing file of loop device $1 (sysfs, else busybox/util-linux losetup output).
loop_backing_file() {
	n=${1#/dev/}
	f=""
	if [ -r "/sys/block/$n/loop/backing_file" ]; then
		read -r f <"/sys/block/$n/loop/backing_file" || true
	fi
	if [ -z "$f" ] && command -v losetup >/dev/null 2>&1; then
		# busybox: "/dev/loop0: 0 /hd-media/x.iso"; util-linux: "/dev/loop0: [..]:.. (/hd-media/x.iso)"
		f=$(losetup "$1" 2>/dev/null | sed -n 's/^[^:]*: .*(\(\/.*\))$/\1/p;t;s/^[^:]*: [0-9]* \(\/.*\)$/\1/p')
	fi
	case "$f" in
		/*' (deleted)' | '') return 1 ;;
		/*) echo "$f" ;;
		*) return 1 ;;
	esac
}

medium=$(mount_source /cdrom 2>/dev/null) || medium=""
if [ -z "$medium" ]; then
	log "install medium unknown: no disk chosen automatically"
	exit 0
fi

case "${medium#/dev/}" in
	loop*)
		bf=$(loop_backing_file "$medium") || bf=""
		src=""
		[ -z "$bf" ] || src=$(mount_source_of_path "$bf") || src=""
		mdisk=""
		[ -z "$src" ] || mdisk=$(parent_disk "$src") || mdisk=""
		if [ -z "$mdisk" ]; then
			log "install medium $medium (${bf:-backing file unknown} on ${src:-?}): disk unknown, no disk chosen automatically"
			exit 0
		fi
		log "install medium $medium = $bf on $src (disk $mdisk)"
		;;
	*)
		mdisk=$(parent_disk "$medium") || mdisk=""
		if [ -z "$mdisk" ]; then
			log "install medium $medium: disk unknown, no disk chosen automatically"
			exit 0
		fi
		;;
esac

for d in $(list-devices disk 2>/dev/null); do
	[ "$d" != "$mdisk" ] || continue
	debconf-set partman-auto/disk "$d"
	log "target disk: $d (install medium: $medium on disk $mdisk)"
	exit 0
done
log "no disk chosen automatically (install medium: $medium on disk $mdisk)"
exit 0
