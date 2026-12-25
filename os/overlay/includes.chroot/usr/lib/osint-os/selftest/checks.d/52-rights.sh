#!/bin/bash
# Files that give rights: set-uid and set-gid programs, file capabilities, places everybody can write to,
# groups that skip the password (HARDENING #34, #65).
# timeout: 600
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

# As verify/expectations/setuid-baseline.txt. A package that brings another one is a finding.
allowed=(/usr/bin/passwd /usr/bin/chage /usr/bin/su /usr/bin/sudo /usr/sbin/unix_chkpwd /usr/bin/pkexec
	/usr/bin/mount /usr/bin/umount /usr/bin/fusermount3 /usr/lib/dbus-1.0/dbus-daemon-launch-helper /usr/bin/ssh-agent)

# Reads every directory of the system: with the root report only.
if needs_root fs.setuid; then
	bad=()
	n=0
	while IFS= read -r -d '' f; do
		n=$((n + 1))
		[[ " ${allowed[*]} " == *" $f "* ]] || bad+=("$f")
	done < <(find / -xdev \( -path /proc -o -path /sys -o -path /home \) -prune -o -type f -perm /6000 -print0 2>/dev/null)
	if [ "${#bad[@]}" -eq 0 ]; then
		pass fs.setuid "$n programs, all known"
	else
		fail fs.setuid "not expected: ${bad[*]} (remove the bit: sudo dpkg-statoverride --update --add root root 0755 FILE)"
	fi

	if ! command -v getcap >/dev/null 2>&1; then
		fail fs.capabilities "getcap missing"
	elif caps="$(getcap -r /usr /opt /etc 2>/dev/null | tr '\n' ' ')" && [ -z "$caps" ]; then
		pass fs.capabilities "no program has rights through file capabilities"
	else
		fail fs.capabilities "$caps"
	fi

	bad=()
	while IFS= read -r -d '' f; do bad+=("$f"); done < <(find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /home \
		-o -path /tmp -o -path /var/tmp -o -path /run \) -prune -o \( -type f -o -type d \) -perm -0002 -print0 2>/dev/null)
	if [ "${#bad[@]}" -eq 0 ]; then
		pass fs.world_writable "no file or directory that every user can change, outside the places for temporary files"
	else
		fail fs.world_writable "${bad[*]:0:20}"
	fi
fi

# polkit asks these groups for no password (Kali's "kali-trusted", systemd's "empower" from "run0 --empower").
bad=()
for g in kali-trusted empower; do
	[ -z "$(getent group "$g" | cut -d: -f4)" ] || bad+=("$g: $(getent group "$g" | cut -d: -f4)")
done
if [ "${#bad[@]}" -eq 0 ]; then
	pass auth.empowered_groups "nobody is in kali-trusted or empower"
else
	fail auth.empowered_groups "root rights without a password: ${bad[*]}"
fi
