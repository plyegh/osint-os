#!/bin/bash
# Our own name and look (HARDENING #73): no logo of Kali, and os-release says what this system is. A picture or a text
# that the owner of the machine chose is not a fault; Kali's own is.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

BRAND=/usr/lib/osint-os/brand
result() { # <id> <text when fine> <faults>...
	local id="$1" fine="$2"
	shift 2
	if [ "$#" -eq 0 ]; then pass "$id" "$fine"; else fail "$id" "$(IFS=';'; echo "$*")"; fi
}
value() { sed -n "s/^$1=//p" "$2" 2>/dev/null | head -n1 | tr -d '"'; }

# ---- name and version ---------------------------------------------------------------------------------------
bad=()
R=/etc/os-release
version="$(value app_version /usr/share/osint-os/BUILDINFO)"
[ "$(value NAME $R)" = "OSINT OS" ] || bad+=("NAME is $(value NAME $R)")
[ "$(value ID $R)" = osint-os ] || bad+=("ID is $(value ID $R)")
[ "$(value ID_LIKE $R)" = "kali debian" ] || bad+=("ID_LIKE is $(value ID_LIKE $R)")
[ -n "$version" ] && [ "$(value VERSION_ID $R)" = "$version" ] || bad+=("version $(value VERSION_ID $R), application ${version:-unknown}")
[ "$(value HOME_URL $R)" = https://github.com/plyegh/osint-os ] || bad+=("HOME_URL is $(value HOME_URL $R)")
[ "$(dpkg-divert --truename /usr/lib/os-release 2>/dev/null)" = /usr/lib/os-release.kali-dist ] || bad+=("an upgrade of base-files would replace it")
result branding.os_release "$(value PRETTY_NAME $R), like Kali and Debian" "${bad[@]}"

bad=()
for f in /etc/issue /etc/issue.net /etc/motd; do
	[ -z "$(grep -s 'Kali GNU/Linux' "$f")" ] || bad+=("$f names Kali as the system")
done
[ -e /etc/kali-motd/disable-all ] || [ ! -e /usr/bin/kali-motd ] || bad+=("terminals show the message of the Kali developers")
result branding.texts "login texts and terminals say OSINT OS" "${bad[@]}"

# ---- pictures -----------------------------------------------------------------------------------------------
bad=()
if ! left="$("$BRAND" --pictures 2>/dev/null)"; then bad+=("the list of pictures or $BRAND is missing")
elif [ -n "$left" ]; then bad+=("$(wc -l <<<"$left") pictures of Kali: $(head -n 3 <<<"$left" | tr '\n' ' ')"); fi
w="$(readlink -f /usr/share/backgrounds/kali-16x9/default)"      # what Xfce shows on a screen without a setting
[ "$w" = /usr/share/osint-os/branding/wallpaper.png ] && [ -s "$w" ] || bad+=("default wallpaper is ${w:-missing}")
result branding.pictures "no logo of Kali in wallpapers, icons, themes and boot pictures" "${bad[@]}"

bad=()
icon="$(value button-icon /etc/xdg/xfce4/whiskermenu/defaults.rc)"
case "$icon" in ''|kali*) bad+=("the button has the icon ${icon:-of the program}") ;; esac
for f in osint-menu kali-panel-menu kali-menu; do      # the old names: for settings from before, and for tools
	[ -s "/usr/local/share/icons/hicolor/scalable/apps/$f.svg" ] || bad+=("icon $f missing")
done
result branding.start_menu "the menu button has our icon" "${bad[@]}"

# ---- boot screens -------------------------------------------------------------------------------------------
bad=()
t="$(value Theme /etc/plymouth/plymouthd.conf)"
case "$t" in ''|kali) bad+=("start picture: theme ${t:-missing}") ;; esac
[ "$t" != osint-os ] || [ -s /usr/share/plymouth/themes/osint-os/logo.png ] || bad+=("start picture without the logo")
[ -s /boot/grub/themes/osint-os/theme.txt ] && [ -s /boot/grub/themes/osint-os/background.png ] || bad+=("theme of the start menu missing")
grep -qsx 'GRUB_THEME="/boot/grub/themes/osint-os/theme.txt"' /etc/default/grub.d/osint-theme.cfg || bad+=("the start menu does not use our theme")
g=/boot/grub/grub.cfg
if [ -r "$g" ]; then
	# "(on /dev/...)": another system on this computer, found by os-prober
	[ -z "$(grep 'themes/kali/\|Kali GNU/Linux' "$g" | grep -v '(on /dev/')" ] || bad+=("$g still names Kali (sudo update-grub)")
fi
result branding.boot "start menu and start picture are ours" "${bad[@]}"

# ---- prompt -------------------------------------------------------------------------------------------------
sign="$(grep -sl '^[^#]*㉿' /etc/skel/.zshrc /etc/skel/.bashrc | tr '\n' ' ')"
if [ -z "$sign" ] && [ -f /etc/skel/.zshrc ]; then pass branding.prompt "user@computer, without Kali's sign"
else fail branding.prompt "Kali's sign in ${sign:-(no .zshrc)}"; fi
