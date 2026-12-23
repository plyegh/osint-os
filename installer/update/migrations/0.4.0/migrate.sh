#!/bin/bash
# OSINT OS 0.3.0 -> 0.4.0 (role 9): what the changed build hooks (0905-0920, 0960, 0970) mean for an installed
# system. Phases: ../README. The files themselves (units, menu, AppArmor, Hangul defaults) are in rootfs/.
# Live-only parts of 0.4.0 (boot menu entry "Tor only", no console auto-login) do not apply here.
set -euo pipefail

X=etc/xdg/xfce4/xfconf/xfce-perchannel-xml
WHISKER=etc/xdg/xfce4/whiskermenu/defaults.rc
TUMBLER=etc/xdg/tumbler/tumbler.rc
NOAUTO=etc/xdg/autostart/kali-noautomount.desktop
SCHEMAS=usr/share/glib-2.0/schemas
OLD_FAV=exo-terminal-emulator.desktop,root-terminal.desktop,exo-file-manager.desktop,xfce-text-editor.desktop,exo-web-browser.desktop,kali-www.desktop,kali-tools.desktop,kali-docs.desktop,kali-bugs.desktop,offsec-training.desktop,exploit-database.desktop,vulnhub.desktop
NEW_FAV=osint-studio.desktop,firefox-esr.desktop,thunar.desktop,qterminal.desktop,org.keepassxc.KeePassXC.desktop,io.gitlab.metadatacleaner.metadatacleaner.desktop,osint-set-password.desktop
HIDDEN=(kali-www kali-tools kali-docs kali-bugs kali-forums kali-nethunter offsec-training
	exploit-database vulnhub kali-maltego-installer)

units=(sysinit.target.wants/osint-net-boot.service multi-user.target.wants/osint-net-resume.service
	timers.target.wants/osint-selftest-report.timer user@1000.service.wants/osint-selftest-login.service)

GREETER=etc/lightdm/lightdm-gtk-greeter.conf
BOOKMARKS=usr/share/firefox-esr/distribution/distribution.ini
FACE=etc/skel/.face
KALI_FACE=ca145ca4857daa11ed5dea6cd782ec67   # md5 of the picture of kali-themes, as dpkg records it
BRANDING=/usr/share/osint-os/branding
APPARMOR_LOCAL=(lightdm-gtk-greeter:greeter system_tor:tor)   # hook 0920

kali_menu() { if [ -x /usr/share/kali-menu/update-kali-menu ]; then /usr/share/kali-menu/update-kali-menu; fi; }

check() {
	# VPN types whose NetworkManager plugin leaves; OpenVPN and WireGuard stay.
	local vpn
	vpn="$(grep -lsE '^service-type=org\.freedesktop\.NetworkManager\.(l2tp|pptp|openconnect|vpnc)$' \
		/etc/NetworkManager/system-connections/* || true)"
	if [ -n "$vpn" ]; then
		printf 'osint-os-update: 0.4.0 no longer supports L2TP, PPTP, OpenConnect and vpnc. You have such VPN connections:\n%s\nDelete them first (network icon > Edit connections), or stay on 0.3.0.\n' "$vpn" >&2
		return 1
	fi
}

files() {
	printf '%s\n' "$WHISKER" "$TUMBLER" "$X/thunar.xml" "$X/xfwm4.xml" "$NOAUTO" \
		"$SCHEMAS/90_osint-os.gschema.override" "$SCHEMAS/gschemas.compiled" \
		etc/zsh/zshrc etc/bash.bashrc etc/updatedb.conf etc/gtk-3.0/settings.ini etc/gtk-4.0/settings.ini \
		"$GREETER" "$BOOKMARKS" "$FACE" etc/cron.d/debsecan "${units[@]/#/etc/systemd/system/}"
	printf 'etc/kali-menu/applications/%s.desktop\n' "${HIDDEN[@]}"
	printf 'etc/apparmor.d/local/%s\n' "${APPARMOR_LOCAL[@]%%:*}"
	sh rootfs/usr/lib/osint-os/keep-config --list
}

apply() {
	local f v s
	cd /
	# hook 0910
	systemctl enable osint-net-boot.service osint-net-resume.service osint-selftest-report.timer osint-selftest-login.service
	rm -f etc/cron.d/debsecan   # clear-text downloads outside the network mode

	# hook 0920
	for f in "${APPARMOR_LOCAL[@]}"; do
		s="etc/apparmor.d/local/${f%%:*}" v="include <abstractions/osint/${f#*:}>"
		[ -f "etc/apparmor.d/${f%%:*}" ] || continue
		grep -qxsF "$v" "$s" || printf '%s\n' "$v" >>"$s"
		apparmor_parser -Q -T -K "etc/apparmor.d/${f%%:*}"
	done

	# hook 0915. Every edit leaves a value alone that somebody already set.
	rm -f "$BOOKMARKS"   # profiles that exist keep their bookmarks
	[ ! -f "$WHISKER" ] || sed -i "s/^favorites=$OLD_FAV\$/favorites=$NEW_FAV/" "$WHISKER"
	install -d -m 0755 etc/kali-menu/applications
	for f in "${HIDDEN[@]}"; do
		[ -e "etc/kali-menu/applications/$f.desktop" ] || ln -sfn /dev/null "etc/kali-menu/applications/$f.desktop"
	done
	kali_menu
	if [ -f "$TUMBLER" ] && grep -qF " /$TUMBLER $(md5sum "$TUMBLER" | cut -d' ' -f1)" \
		<<<"$(dpkg-query -W -f '${Conffiles}\n')"; then
		awk '/^\[/ { keep = ($0 == "[PixbufThumbnailer]") }
			/^Disabled=/ { print "Disabled=" (keep ? "false" : "true"); next } { print }' "$TUMBLER" >"$TUMBLER.osint"
		cat "$TUMBLER.osint" >"$TUMBLER"
		rm -f "$TUMBLER.osint"
	fi
	if [ -f "$X/thunar.xml" ] && ! grep -q 'misc-thumbnail-mode' "$X/thunar.xml"; then
		sed -i 's#^</channel>#  <property name="misc-thumbnail-mode" type="string" value="THUNAR_THUMBNAIL_MODE_NEVER"/>\n</channel>#' "$X/thunar.xml"
	fi
	if [ -f "$X/xfwm4.xml" ] && ! grep -q 'placement_ratio' "$X/xfwm4.xml"; then
		sed -i 's#^\(    \)\(<property name="workspace_count".*\)$#\1<property name="placement_mode" type="string" value="center"/>\n\1<property name="placement_ratio" type="int" value="100"/>\n\1\2#' "$X/xfwm4.xml"
	fi
	[ ! -f "$NOAUTO" ] || grep -qx 'Hidden=true' "$NOAUTO" || printf 'Hidden=true\n' >>"$NOAUTO"
	printf '[org.gnome.desktop.media-handling]\nautomount=false\nautomount-open=false\nautorun-never=true\n' \
		>"$SCHEMAS/90_osint-os.gschema.override"
	glib-compile-schemas "$SCHEMAS"
	if [ -f etc/zsh/zshrc ] && ! grep -q '^HISTORY_IGNORE=' etc/zsh/zshrc; then
		printf "\\n# OSINT OS: commands with the subject of an investigation stay out of ~/.zsh_history\\nHISTORY_IGNORE='(osint|osint *)'\\n" >>etc/zsh/zshrc
	fi
	if [ -f etc/bash.bashrc ] && ! grep -q '^HISTIGNORE=' etc/bash.bashrc; then
		printf "\\n# OSINT OS: commands with the subject of an investigation stay out of ~/.bash_history\\nHISTIGNORE='osint:osint *'\\n" >>etc/bash.bashrc
	fi
	if [ -f etc/updatedb.conf ] && ! grep -Eq '^PRUNEPATHS="([^"]* )?/home[ "]' etc/updatedb.conf; then
		sed -i 's#^PRUNEPATHS="#PRUNEPATHS="/home /root #' etc/updatedb.conf
	fi
	for v in 3.0 4.0; do
		install -d -m 0755 "etc/gtk-$v"
		s="etc/gtk-$v/settings.ini"
		[ -f "$s" ] || printf '[Settings]\n' >"$s"
		grep -q '^gtk-recent-files-enabled=' "$s" || sed -i '/^\[Settings\]/a gtk-recent-files-enabled=0' "$s"
		chmod 0644 "$s"
	done

	# hooks 0960, 0970: last, the desktop files are complete now
	[ ! -f "$GREETER" ] || sed -i -E "s|^(default-user-image *= *)$BRANDING/logo-256\.png\$|\1$BRANDING/avatar.png|" "$GREETER"
	if [ "$(md5sum "$FACE" 2>/dev/null | cut -d' ' -f1)" = "$KALI_FACE" ]; then install -m 0644 "$BRANDING/avatar.png" "$FACE"; fi
	usr/lib/osint-os/keep-config
}

# The saved files are back; dpkg must not go on putting Kali's templates aside.
undo() {
	local t
	while read -r t; do
		dpkg-divert --local --no-rename --divert "$t.kali-dist" --remove "$t" >/dev/null
	done < <(dpkg-divert --list '/usr/share/kali-*' | sed -n 's/^local diversion of \(.*\) to \1\.kali-dist$/\1/p')
	kali_menu
}

# The four metapackages leave; what they brought stays (hook 0905), also after a later autoremove.
before_removal() {
	local m k listed keep=()
	listed=" $(sed -n 's/^remove //p' remove.txt | tr '\n' ' ')"
	for m in kali-linux-core kali-system-core kali-desktop-xfce kali-desktop-core; do
		for k in $(dpkg-query -W -f '${Depends}, ${Recommends}' "$m" 2>/dev/null | tr ',|' '\n' \
			| sed -e 's/([^)]*)//g' -e 's/:any//' -e 's/[[:space:]]//g' | sort -u); do
			[[ "$listed" != *" $k "* ]] || continue
			keep+=("$k")
		done
	done
	# shellcheck disable=SC2054
	keep+=(network-manager network-manager-applet nm-connection-editor network-manager-openvpn
		network-manager-openvpn-gnome orca onboard pipewire-pulse wireplumber xfce4 xfce4-screensaver lightdm thunar
		gvfs-backends openssh-client firefox-esr tor nftables apparmor bubblewrap fcitx5-hangul gir1.2-webkit2-4.1
		keepassxc theharvester dnsrecon waymore gitxray gallery-dl yt-dlp ffmpeg poppler-utils tesseract-ocr
		libimage-exiftool-perl fonts-dejavu-core)
	for k in "${keep[@]}"; do
		[ "$(dpkg-query -W -f '${db:Status-Abbrev}' "$k" 2>/dev/null)" != "ii " ] || printf '%s\n' "$k"
	done | sort -u | xargs -r apt-mark manual >/dev/null
}

# The removal of openssh-server also takes the mask of its alias (hook 0910: masks stay for a later install).
after_removal() { [ -e /etc/systemd/system/sshd.service ] || ln -sfn /dev/null /etc/systemd/system/sshd.service; }

# Hangul needs no change here: it reaches every user through /etc/xdg/fcitx5 and Xsession.d, and the
# menu favourites through defaults.rc (Xfce stores them per user only once changed). Own settings win.
user() {
	local p="$HOME/.config/fcitx5/profile"
	if [ -f "$HOME/.face" ] && [ ! -L "$HOME/.face" ] \
		&& [ "$(md5sum "$HOME/.face" | cut -d' ' -f1)" = "$KALI_FACE" ]; then
		cat "$BRANDING/avatar.png" >"$HOME/.face"
	fi
	if [ -f "$p" ] && ! grep -qx 'Name=hangul' "$p"; then
		echo "your own input settings (~/.config/fcitx5/profile) have no Hangul; they were not changed"
	else
		echo "Hangul input: Shift+Space or the Hangul key after the restart. Korean menus and the right Alt key as Hangul key: menu 'OSINT OS' > first setup"
	fi
}

case "${1:-}" in
	check|files|apply|undo|user) "$1" ;;
	before-removal) before_removal ;;
	after-removal) after_removal ;;
	*) echo "usage: migrate.sh check|files|apply|undo|before-removal|after-removal|user" >&2; exit 64 ;;
esac
