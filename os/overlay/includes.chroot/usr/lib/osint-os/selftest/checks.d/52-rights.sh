#!/bin/bash
# Files that give rights: set-uid and set-gid programs, file capabilities, places everybody can write to,
# groups that skip the password (HARDENING #34, #65).
# timeout: 600
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

# As verify/expectations/setuid-baseline.txt. A package that brings another one is a finding.
allowed=(/usr/bin/passwd /usr/bin/chage /usr/bin/su /usr/bin/sudo /usr/sbin/unix_chkpwd /usr/bin/pkexec
	/usr/bin/mount /usr/bin/umount /usr/bin/fusermount3 /usr/lib/dbus-1.0/dbus-daemon-launch-helper /usr/bin/ssh-agent)

# Set-group-ID programs of packages that left the image with 0.8.0. An updated system may keep them (the update says
# why), and without the bit cron would not work. "<file>": "<package> <group>"
declare -A older=([/usr/bin/crontab]="cron crontab" [/usr/bin/dotlockfile]="liblockfile-bin mail" [/usr/bin/plocate]="plocate plocate")
older_and_kept() { # <file>
	local pkg group
	read -r pkg group <<<"${older[$1]:-}"
	[ -n "$pkg" ] && updated_system && installed "$pkg" && [ "$(dpkg-query -S "$1" 2>/dev/null)" = "$pkg: $1" ] \
		&& [ "$(stat -c '%a %U %G' "$1" 2>/dev/null)" = "2755 root $group" ]
}
# find_all <argument of find>...: fills "found"; "rc" is the exit status of find
find_all() {
	mapfile -d '' -t found < <(find "$@" 2>/dev/null; printf '%s\0' "$?")
	rc="${found[-1]}"
	unset 'found[-1]'
}

# Reads every directory of the system: with the root report only.
if needs_root fs.setuid; then
	bad=() left=() seen=0
	find_all / -xdev -ignore_readdir_race \( -path /proc -o -path /sys -o -path /home \) -prune -o -type f -perm /6000 -print0
	for f in "${found[@]}"; do
		if [ "$f" = /usr/bin/sudo ]; then seen=1; fi
		if [[ " ${allowed[*]} " == *" $f "* ]]; then continue; fi
		if older_and_kept "$f"; then left+=("$f (${older[$f]% *})")
		elif [ -n "${older[$f]:-}" ]; then bad+=("$f (if you do not need it: sudo apt purge ${older[$f]% *})")
		else bad+=("$f (remove the bit: sudo dpkg-statoverride --update --add root root 0755 $f)"); fi
	done
	if [ "${#bad[@]}" -gt 0 ]; then
		fail fs.setuid "not expected: ${bad[*]}"
	elif [ "$seen" -eq 0 ]; then
		fail fs.setuid "the search does not work: it did not even find sudo (find ended with ${rc})"
	elif [ "$rc" != 0 ]; then
		warn fs.setuid "${#found[@]} programs, all known, but some directories could not be read (find ended with ${rc})"
	else
		pass fs.setuid "${#found[@]} programs, all known"
	fi
	[ "${#left[@]}" -eq 0 ] || info fs.setgid_kept "belong to packages that the update left in place: ${left[*]}"

	if ! command -v getcap >/dev/null 2>&1; then
		fail fs.capabilities "getcap missing"
	elif ! caps="$(getcap -r /usr /opt /etc 2>/dev/null)"; then
		fail fs.capabilities "getcap failed, nothing is known"
	elif [ -z "$caps" ]; then
		pass fs.capabilities "no program has rights through file capabilities"
	else
		fail fs.capabilities "$(tr '\n' ' ' <<<"$caps")"
	fi

	bad=() seen=0
	# /usr/bin is always printed: without it the search did not work
	find_all / -xdev -ignore_readdir_race \( -path /proc -o -path /sys -o -path /dev -o -path /home \
		-o -path /tmp -o -path /var/tmp -o -path /run \) -prune -o -path /usr/bin -print0 -o \( -type f -o -type d \) -perm -0002 -print0
	for f in "${found[@]}"; do
		if [ "$f" = /usr/bin ]; then seen=1; [ -n "$(find /usr/bin -maxdepth 0 -perm -0002)" ] || continue; fi
		bad+=("$f")
	done
	if [ "${#bad[@]}" -gt 0 ]; then
		fail fs.world_writable "${bad[*]:0:20}"
	elif [ "$seen" -eq 0 ]; then
		fail fs.world_writable "the search does not work (find ended with ${rc})"
	elif [ "$rc" != 0 ]; then
		warn fs.world_writable "nothing found, but some directories could not be read (find ended with ${rc})"
	else
		pass fs.world_writable "no file or directory that every user can change, outside the places for temporary files"
	fi
fi

# polkit asks these groups for no password (Kali's "kali-trusted", systemd's "empower" from "run0 --empower").
bad=()
getent group root >/dev/null || bad+=("the groups cannot be read")
for g in kali-trusted empower; do
	rc=0
	line="$(getent group "$g")" || rc=$?
	# 2: there is no such group
	case "$rc" in 0) [ -z "$(cut -d: -f4 <<<"$line")" ] || bad+=("$g: $(cut -d: -f4 <<<"$line")") ;; 2) ;; *) bad+=("$g: unknown (getent ended with ${rc})") ;; esac
done
if [ "${#bad[@]}" -eq 0 ]; then
	pass auth.empowered_groups "nobody is in kali-trusted or empower"
else
	fail auth.empowered_groups "root rights without a password: ${bad[*]}"
fi
