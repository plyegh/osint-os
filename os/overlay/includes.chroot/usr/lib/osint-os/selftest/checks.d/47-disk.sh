#!/bin/bash
# Disk encryption of an installed system: LUKS2 with argon2id and a 512-bit XTS key (the installer's defaults).
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

if [ -e /run/live/medium ]; then
	skip disk.encryption "live system: nothing is written to a disk"
	exit 0
fi
needs_root disk.encryption || exit 0
src="$(findmnt -no SOURCE / 2>/dev/null)"
# every encrypted partition below the root file system (LVM in between)
luks="$(lsblk -nrspo NAME,FSTYPE "$src" 2>/dev/null | awk '$2 == "crypto_LUKS" { print $1 }' | sort -u)"
if [ -z "$luks" ]; then
	warn disk.encryption "the disk is not encrypted: anybody who has it can read the cases"
	exit 0
fi
for d in $luks; do
	dump="$(cryptsetup luksDump "$d" 2>/dev/null)"
	bad=()
	grep -qE '^Version:[[:space:]]+2$' <<<"$dump" || bad+=("not LUKS2")
	grep -q 'cipher: aes-xts-plain64' <<<"$dump" || bad+=("cipher is not aes-xts-plain64")
	grep -qE 'Key:[[:space:]]+512 bits' <<<"$dump" || bad+=("key is not 512 bits")
	# every key slot: one weak slot is enough for an attacker
	pbkdf="$(awk '/^Keyslots:/ { k = 1; next } /^[A-Z]/ { k = 0 } k && /PBKDF:/ { print $2 }' <<<"$dump" | sort -u | tr '\n' ' ')"
	[ "$pbkdf" = "argon2id " ] || bad+=("key derivation: ${pbkdf:-unknown}")
	if [ "${#bad[@]}" -eq 0 ]; then
		pass disk.encryption "$d: LUKS2, argon2id, AES-256 XTS"
	else
		fail disk.encryption "$d: $(IFS=';'; echo "${bad[*]}")"
	fi
done
