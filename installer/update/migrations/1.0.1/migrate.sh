#!/bin/bash
# OSINT OS 1.0.0 -> 1.0.1 (role 3). Phases: ../README.
# Hook 0400 (Firefox from Debian, new images only: an installed system gets it from Kali). Hook 0965 (own name and look, HARDENING #73) and the longer list of 0970. No package comes or goes. Hook 0980 (name of
# the medium), the logo files of the installer (os/build.sh) and hook zz are for new images only; 0900: modes, set by
# apply.sh. Names that stay on an updated system: the EFI directory "kali" (see efi_name).
set -euo pipefail

BRAND=/usr/lib/osint-os/brand
KEEP=/usr/lib/osint-os/keep-config
EFI_NAME=/etc/default/grub.d/osint-efi-name.cfg
ROOT_FILES=(.face .zshrc .bashrc)
SAVED=/var/lib/osint-os/update-backup/root-files      # "undo" runs from the same directory
# files of packages that are diverted since 1.0.1
DIVERTED=(/usr/lib/os-release /etc/issue /etc/issue.net /usr/share/backgrounds/kali-16x9/default /usr/share/kali-themes/face-root.svg
	/usr/share/kali-themes/etc/plymouth/plymouthd.conf /usr/share/kali-defaults/etc/skel/.bashrc
	/usr/share/kali-defaults/etc/zsh/newuser.zshrc.recommended)

boot_files() {
	if command -v update-grub >/dev/null && [ -d /boot/grub ]; then update-grub >/dev/null 2>&1; fi
	if command -v update-initramfs >/dev/null; then update-initramfs -u -k all >/dev/null; fi
}

# efi_name: GRUB names its directory on the EFI partition after the system. This computer starts from EFI/kali; an
# upgrade of GRUB must go on writing there, or the old program would load modules of the new version and stop. The
# start menu itself (grub-mkconfig) has the new name.
efi_name() {
	if [ ! -d /boot/efi/EFI/kali ] || [ -d /boot/efi/EFI/osint ]; then return 0; fi
	cat >"$EFI_NAME" <<'END'
# Written by the update to OSINT OS 1.0.1: this computer starts from the directory EFI/kali, where the installer of an
# earlier version put GRUB. Upgrades of GRUB go on writing there. Do not delete this file.
case "$0" in *grub-mkconfig) ;; *) GRUB_DISTRIBUTOR=Kali ;; esac
END
	chmod 0644 "$EFI_NAME"
}

files() {
	sh rootfs/usr/lib/osint-os/brand --list
	sh rootfs/usr/lib/osint-os/keep-config --list
	printf '%s\n' "${EFI_NAME#/}"
}

apply() {
	local f
	mkdir -p "$SAVED"
	for f in "${ROOT_FILES[@]}"; do [ ! -f "/root/$f" ] || [ -e "$SAVED/$f" ] || cp -a "/root/$f" "$SAVED/$f"; done
	sync -f "$SAVED"
	"$BRAND"
	"$KEEP"
	efi_name
	boot_files
}

undo() {
	local f list
	set +e      # one failure must not keep the next steps from running
	list="$(dirname "$(readlink -f "$0")")/root-files"
	for f in "${ROOT_FILES[@]}"; do [ ! -e "$list/$f" ] || cp -a "$list/$f" "/root/$f"; done
	for f in "${DIVERTED[@]}"; do
		if [ "$(dpkg-divert --truename "$f")" = "$f.kali-dist" ]; then
			dpkg-divert --local --no-rename --divert "$f.kali-dist" --remove "$f" >/dev/null
		fi
	done
	rm -rf /boot/grub/themes/osint-os
	if [ -d /boot/grub/themes/kali ]; then cp /usr/share/grub/themes/kali/grub-*.png /boot/grub/themes/kali/; fi
	boot_files
}

# user: only Kali's own lines and picture; whoever changed them keeps their own
user() {
	local f
	for f in "$HOME/.zshrc" "$HOME/.bashrc"; do
		if [ -f "$f" ] && [ ! -L "$f" ]; then sed -i 's/^\([[:space:]]*\)prompt_symbol=㉿$/\1prompt_symbol=@/' "$f"; fi
	done
}

case "${1:-}" in
	files|apply|undo|user) "$1" ;;
	check|wanted|settings|before-removal|after-removal) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
