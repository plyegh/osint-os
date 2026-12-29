#!/bin/bash
# Desktop: Hangul input available and offline, libraries of Studio's terminal and the page renderer, thumbnailers that parse hostile files off, menu.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

# ---- Hangul input ---------------------------------------------------------------------------
so="$(find /usr/lib -path '*/fcitx5/libhangul.so' 2>/dev/null | head -n1)"
gtk="$(find /usr/lib -path '*/gtk-3.0/3.0.0/immodules/im-fcitx5.so' 2>/dev/null | head -n1)"
bad=()
[ -x /usr/bin/fcitx5 ] || bad+=("fcitx5 missing")
[ -n "$so" ] && [ -r /usr/share/fcitx5/inputmethod/hangul.conf ] || bad+=("Hangul engine missing")
[ -z "$so" ] || ! ldd "$so" 2>/dev/null | grep -q 'not found' || bad+=("Hangul engine: library missing")
[ -n "$gtk" ] || bad+=("GTK 3 input module missing (Studio, Firefox)")
qt="$(find /usr/lib -path '*/qt6/plugins/platforminputcontexts/libfcitx5platforminputcontextplugin.so' 2>/dev/null | head -n1)"
[ -n "$qt" ] || bad+=("Qt 6 input module missing (terminal, KeePassXC)")
[ -z "$qt" ] || ! ldd "$qt" 2>/dev/null | grep -q 'not found' || bad+=("Qt 6 input module: library missing")
grep -qsx 'Name=hangul' /etc/xdg/fcitx5/profile || bad+=("profile without Hangul")
grep -qsx '0=Hangul' /etc/xdg/fcitx5/config && grep -qsx '1=Shift+space' /etc/xdg/fcitx5/config || bad+=("toggle keys changed")
grep -qs 'GTK_IM_MODULE=fcitx' /etc/X11/Xsession.d/41osint-session || bad+=("session does not use fcitx5")
grep -qsx 'Exec=/usr/bin/fcitx5 -d' /etc/xdg/autostart/osint-hangul.desktop || bad+=("not started with the session")
if [ "${#bad[@]}" -eq 0 ]; then
	pass desktop.hangul "fcitx5 with the Hangul engine (Hangul key, Shift+Space), starts with the session"
else
	fail desktop.hangul "$(IFS=';'; echo "${bad[*]}")"
fi
# Running session: the engine must answer. Root asks as the session's user.
U=osint
uid="$(id -u "$U" 2>/dev/null)"
wait_desktop
if [ -z "$uid" ] || ! pgrep -u "$uid" -x xfce4-session >/dev/null 2>&1; then
	skip desktop.hangul_running "no desktop session"
elif ! is_root && [ "$(id -u)" != "$uid" ]; then
	skip desktop.hangul_running "needs the desktop user"
else
	run=(env "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/${uid}/bus" timeout 20)
	! is_root || run=(runuser -u "$U" -- "${run[@]}")
	im="$("${run[@]}" gdbus call --session --dest org.fcitx.Fcitx5 --object-path /controller \
		--method org.fcitx.Fcitx.Controller1.InputMethodGroupInfo Default 2>/dev/null)" || im=""
	case "$im" in
		*"'hangul'"*) pass desktop.hangul_running "fcitx5 runs and offers Hangul" ;;
		*) fail desktop.hangul_running "fcitx5 does not answer in the session of $U" ;;
	esac
	# The list above is only the configured group. Really type something, but not while somebody works.
	if selftest_boot; then
		typed="$("${run[@]}" /usr/bin/python3 -I - <"$(dirname "${BASH_SOURCE[0]}")/../hangul_typing.py" 2>&1 | tail -n1)"
		if [ "$typed" = "typed ok" ]; then
			pass desktop.hangul_typing "the keys g and k give a Hangul syllable"
		else
			fail desktop.hangul_typing "no Hangul: $(printf '%s' "$typed" | tr -cd '[:print:]' | cut -c1-200)"
		fi
	fi
fi
# No downloading add-on and no clipboard recorder.
extra="$(find /usr/share/fcitx5/addon -name '*.conf' 2>/dev/null | grep -Ei 'cloud|pinyin|rime|lua' | tr '\n' ' ')"
if [ -z "$extra" ] && [ -d /usr/share/fcitx5/addon ] && grep -qsx '0=clipboard' /etc/xdg/fcitx5/config; then
	pass desktop.hangul_offline "no network add-ons, clipboard recorder off"
else
	fail desktop.hangul_offline "unexpected input add-ons: ${extra:-clipboard recorder on}"
fi

# ---- parts of Studio and of the page renderer that come from Kali's packages ----------------------
# The terminal beside a case: the library itself, not only its description. No display is needed for that.
said="$(timeout 60 /usr/bin/python3 -I -c 'import gi
gi.require_version("Vte", "2.91")
from gi.repository import Vte
print("vte", Vte.get_major_version(), Vte.get_minor_version())' 2>&1 | tail -n1)"
case "$said" in
	"vte 0 "*) pass desktop.terminal "libvte ${said#vte } loads (terminal in OSINT Studio)" ;;
	*) fail desktop.terminal "libvte does not load: $(printf '%s' "$said" | tr -cd '[:print:]' | cut -c1-200)" ;;
esac
b=/usr/bin/broadwayd
if [ ! -x "$b" ]; then
	fail desktop.page_renderer "$b missing (package libgtk-3-bin): pages that need JavaScript cannot be read"
elif ldd "$b" 2>/dev/null | grep -q 'not found'; then
	fail desktop.page_renderer "$b: library missing"
else
	pass desktop.page_renderer "$b is there"
fi

# ---- standard folders: no question about new names after a change of the language ------------------
bad=()
[ ! -e /etc/xdg/autostart/user-dirs-update-gtk.desktop ] || bad+=("xdg-user-dirs-gtk starts by itself and asks")
grep -qsx 'path-exclude=/etc/xdg/autostart/user-dirs-update-gtk.desktop' /etc/dpkg/dpkg.cfg.d/osint-os || bad+=("a package upgrade would bring it back")
grep -qsx 'Exec=/usr/lib/osint-os/folder-bookmarks' /etc/xdg/autostart/osint-folders.desktop && [ -x /usr/lib/osint-os/folder-bookmarks ] \
	|| bad+=("our own entry missing")
if [ "${#bad[@]}" -eq 0 ]; then
	pass desktop.folders "the standard folders keep their names, without a question at login"
else
	warn desktop.folders "$(IFS=';'; echo "${bad[*]}")"
fi

# ---- thumbnails: opening a folder must not run video / PDF / font parsers ------------------
T=/etc/xdg/tumbler/tumbler.rc
on="$(awk -F'[][]' '/^\[/ { s = $2 } /^Disabled=false/ { print s }' "$T" 2>/dev/null | grep -vx PixbufThumbnailer | tr '\n' ' ')"
if [ -r "$T" ] && [ -z "$on" ] \
	&& grep -q 'name="misc-thumbnail-mode" type="string" value="THUNAR_THUMBNAIL_MODE_NEVER"' /etc/xdg/xfce4/xfconf/xfce-perchannel-xml/thunar.xml 2>/dev/null; then
	pass desktop.thumbnailers "file manager makes no thumbnails; only the sandboxed image loader is left"
elif [ ! -e "$T" ]; then
	pass desktop.thumbnailers "no thumbnailer installed"
else
	fail desktop.thumbnailers "active: ${on:-thumbnail mode of the file manager}"
fi

# ---- file manager: no entry that starts a missing program, or opens files with more rights than the viewers -----
bad=()
while read -r cmd; do
	command -v "$cmd" >/dev/null || bad+=("menu entry for $cmd, which is missing")
	case "$cmd" in pkexec|sudo|su) bad+=("menu entry that runs as root") ;; esac
done < <(sed -nE 's#.*<command>([^ <]+).*#\1#p' /etc/xdg/Thunar/uca.xml 2>/dev/null)
grep -qs '<command>exo-open ' /etc/xdg/Thunar/uca.xml || bad+=("no context menu of ours")
for f in /usr/lib/*/thunarx-3/thunar-{apr,wallpaper-plugin}.so /usr/share/polkit-1/actions/org.xfce.{thunar,mousepad}.policy \
	/usr/share/Thunar/sendto/*.desktop; do
	[ ! -e "$f" ] || bad+=("$f")
done
if [ "${#bad[@]}" -eq 0 ]; then
	pass desktop.file_manager "no menu entry of its own runs as root, starts a missing program or reads files outside the viewers"
else
	fail desktop.file_manager "$(IFS=';'; echo "${bad[*]}")"
fi

# ---- menu -----------------------------------------------------------------------------------
if grep -qs '<Name>OSINT OS</Name>' /etc/xdg/menus/xfce-applications.menu \
	&& grep -qs '^favorites=osint-studio.desktop,' /etc/xdg/xfce4/whiskermenu/defaults.rc; then
	pass desktop.menu "OSINT OS menu and favourites"
else
	warn desktop.menu "OSINT OS menu or favourites missing (replaced by an update?)"
fi
# The user guide (menu, OSINT Studio) is part of the image and works offline: nothing in it is loaded from elsewhere.
bad=()
for l in ko en; do
	f="/usr/share/osint-os/docs/GUIDE.$l.html"
	if [ "$(stat -c '%a %U' "$f" 2>/dev/null)" != "644 root" ] || [ ! -s "$f" ]; then bad+=("$f missing or not 0644 root")
	elif grep -qiE '<script|<iframe|<(link|img|source|video|audio)[^>]*(src|srcset|href)=.?(https?:)?//|url\(.?(https?:)?//' "$f"; then bad+=("$f loads something"); fi
done
grep -qsx 'Exec=/usr/lib/osint-os/menu-action guide' /usr/share/applications/osint-guide.desktop || bad+=("no menu entry")
if [ "${#bad[@]}" -eq 0 ]; then
	pass desktop.guide "Korean and English, in the menu, nothing loaded from the internet"
else
	fail desktop.guide "$(IFS=';'; echo "${bad[*]}")"
fi
# Kali's packages copy their templates over our files now and then: the templates are ours (keep-config).
lost="" n=0
while read -r t; do
	n=$((n + 1))
	case "$t" in *.kali-dist) continue ;; esac
	cmp -s "/$t" "/etc/${t#*/etc/}" || lost="$lost $t"
done < <(/usr/lib/osint-os/keep-config --list 2>/dev/null || echo "keep-config failed")
if [ "$n" -eq 0 ]; then
	warn desktop.keep_config "no template of ours is known: package upgrades can replace our versions"
elif [ -z "$lost" ]; then
	pass desktop.keep_config "package upgrades keep the menu and desktop settings"
else
	warn desktop.keep_config "a package upgrade can replace our version:$lost"
fi
