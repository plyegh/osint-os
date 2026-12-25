#!/bin/bash
# Programs that open downloaded files (HARDENING #60): the right ones start, each confined by its AppArmor profile,
# and a file of one case does not show the others (usr/lib/osint-os/open-file).
# timeout: 1200
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

U=osint
LIB=/usr/lib/osint-os
PROBE="$(dirname "${BASH_SOURCE[0]}")/../opener_probe.py"
WRAPPED=(atril engrampa mousepad ristretto)

# ---- which program opens what: the system's choice, without the user's own settings -------------------------------
bad=()
for p in "${WRAPPED[@]}"; do
	[ "$(stat -c '%a %U' "/usr/local/bin/$p" 2>/dev/null)" = "755 root" ] && grep -qxF "exec $LIB/open-file $p \"\$@\"" "/usr/local/bin/$p" \
		|| bad+=("/usr/local/bin/$p is not our wrapper")
done
default_for() {
	env -i PATH=/usr/bin:/bin LC_ALL=C HOME=/nonexistent XDG_CURRENT_DESKTOP=XFCE \
		XDG_DATA_DIRS=/usr/share/xfce4:/usr/local/share:/usr/share gio mime "$1" 2>/dev/null \
		| sed -nE '1s/^Default application.*: ([^ ]+)$/\1/p'
}
while read -r type want; do
	got="$(default_for "$type")"
	[ "$got" = "$want.desktop" ] || bad+=("$type opens with ${got:-nothing}")
done <<'T'
application/pdf atril
image/jpeg org.xfce.ristretto
image/png org.xfce.ristretto
image/svg+xml org.xfce.ristretto
image/tiff org.xfce.ristretto
image/webp org.xfce.ristretto
application/zip engrampa
application/epub+zip engrampa
application/x-cd-image engrampa
application/x-raw-disk-image engrampa
text/plain org.xfce.mousepad
application/x-desktop org.xfce.mousepad
application/x-shellscript org.xfce.mousepad
application/pkix-cert gcr-viewer
T
if [ "${#bad[@]}" -eq 0 ]; then
	pass openers.defaults "documents, pictures, text, archives and certificates open in confined programs"
else
	fail openers.defaults "$(IFS=';'; echo "${bad[*]}")"
fi

# Studio and Firefox may start these outside their profiles, with an environment they choose: no code from it.
bad=()
t="$(mktemp)"
echo 'echo OSINT-PROBE' >"$t"
chmod 0644 "$t"
for h in open-file open-url watch-timer; do
	out="$(BASH_ENV="$t" ENV="$t" timeout 20 "$LIB/$h" 2>&1 </dev/null)"
	[[ "$out" == usage:* ]] || bad+=("$h: ${out:0:80}")
done
for p in "${WRAPPED[@]}"; do [ "$(head -n1 "/usr/local/bin/$p" 2>/dev/null)" = '#!/bin/bash -p' ] || bad+=("$p without -p"); done
rm -f "$t"
if [ "${#bad[@]}" -eq 0 ]; then
	pass openers.helper_env "helpers outside the profiles take no code from the environment"
else
	fail openers.helper_env "$(IFS=';'; echo "${bad[*]}")"
fi

needs_root openers.probe || exit 0
pf=/sys/kernel/security/apparmor/profiles
uid="$(id -u "$U" 2>/dev/null)"
home="$(getent passwd "$U" | cut -d: -f6)"
if [ -z "$uid" ] || [ ! -d "$home" ] || [ ! -r "$pf" ]; then
	skip openers.probe "user $U or AppArmor missing"
	exit 0
fi
run="/run/user/${uid}"
as_user() { (cd / && timeout 120 runuser -u "$U" -- env -i HOME="$home" PATH=/usr/local/bin:/usr/bin:/bin LC_ALL=C.UTF-8 XDG_RUNTIME_DIR="$run" "$@"); }

# Two empty case folders for the time of the check. Their names cannot be those of real cases (they start with a dot).
A="$home/cases/.osint-probe-a" B="$home/cases/.osint-probe-b"
own_cases=0
cleanup() {
	as_user rm -rf -- "$A" "$B" "$home/.osint-probe-code"
	[ "$own_cases" -eq 0 ] || as_user rmdir -- "$home/cases" 2>/dev/null
}
trap cleanup EXIT
if [ ! -e "$home/cases" ]; then own_cases=1; as_user mkdir -m 0700 -- "$home/cases"; fi
as_user mkdir -p -- "$A/files" "$A/evidence" "$B/files" "$home/.cache"
as_user cp /etc/os-release "$home/.osint-probe-code"

# ---- what each profile lets a taken-over program do --------------------------------------------------------------
probe() { # [aa-exec -p <profile> --]
	as_user "$@" /usr/bin/python3 -I - "$home" "$run" "$A" <"$PROBE" 2>&1 | tr '\n' ' ' | sed 's/ $//'
}
all="$(probe)"
declare -A ALLOWED=(
	[osint-viewer]="case-read case-write cache-write"
	[osint-archive]="case-read case-write cache-write"
	[osint-metadata]="case-read case-write cache-write"
	[osint-thumbnailer]="cache-write"
)
for p in osint-viewer osint-archive osint-metadata osint-thumbnailer; do
	if ! grep -qx "$p (enforce)" "$pf"; then
		fail "openers.probe.$p" "profile not loaded in enforce mode"
	elif [[ "$all" == *'?'* || "$all" != *tcp4* || "$all" != *tcp6* || "$all" != *run-program* || "$all" != *case-write* ]]; then
		fail "openers.probe.$p" "the probe does not work: ${all:0:300}"
	else
		out="$(probe /usr/bin/aa-exec -p "$p" --)"
		if [ "$out" = "${ALLOWED[$p]}" ]; then
			pass "openers.probe.$p" "possible: ${out}; refused: $(($(wc -w <<<"$all") - $(wc -w <<<"$out"))) other things"
		else
			fail "openers.probe.$p" "possible: ${out:0:300} (expected: ${ALLOWED[$p]})"
		fi
	fi
done
# exiftool has to work everywhere the engine uses it: "allow all" without network, keys and start-up files
out="$(probe /usr/bin/aa-exec -p osint-exiftool --)"
if [[ "$out" != *case-read* || "$out" == *'?'* ]]; then
	fail openers.probe.osint-exiftool "the probe does not work: ${out:0:300}"
elif grep -qE '(tcp|udp|append:|read:\.(ssh|gnupg|local/share/keyrings|mozilla|config/mozilla))' <<<"$out"; then
	fail openers.probe.osint-exiftool "possible: ${out:0:300}"
else
	pass openers.probe.osint-exiftool "no network, keys, browser profile or start-up files"
fi

# ---- session bus: nothing that acts outside the profile ----------------------------------------------------------
call() { # <profile or ""> <destination> <path> <method> [argument...]
	local in=() p="$1" dest="$2" path="$3" method="$4"
	shift 4
	[ -z "$p" ] || in=(/usr/bin/aa-exec -p "$p" --)
	as_user "${in[@]}" /usr/bin/dbus-send --bus="unix:path=$run/bus" --print-reply --reply-timeout=20000 --dest="$dest" "$path" "$method" "$@" 2>&1 | tr '\n' ' '
}
if [ ! -S "$run/bus" ] || [[ "$(call "" org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.GetId)" != *"method return"* ]]; then
	for p in osint-viewer osint-archive osint-metadata osint-thumbnailer; do skip "openers.bus.$p" "no session of $U"; done
else
	for p in osint-viewer osint-archive osint-metadata osint-thumbnailer; do
		open=()
		[[ "$(call "$p" org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.GetId)" == *"method return"* ]] || open+=("the bus itself is closed")
		# These ask or name things that do not exist; none of them changes anything.
		while read -r what dest path method args; do
			# shellcheck disable=SC2086 # arguments without spaces
			[[ "$(call "$p" "$dest" "$path" "$method" $args)" == *AccessDenied* ]] || open+=("$what")
		done <<'T'
keyring org.freedesktop.secrets /org/freedesktop/secrets org.freedesktop.DBus.Properties.GetAll string:org.freedesktop.Secret.Service
services org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager.GetUnit string:osint-probe.service
settings org.xfce.Xfconf /org/xfce/Xfconf org.xfce.Xfconf.ResetProperty string:osint-probe string:/osint-probe boolean:false
file-manager org.freedesktop.FileManager1 /org/freedesktop/FileManager1 org.freedesktop.DBus.Properties.GetAll string:org.freedesktop.FileManager1
open-uri org.freedesktop.portal.Desktop /org/freedesktop/portal/desktop org.freedesktop.portal.OpenURI.OpenURI string:- string:osint-probe:
T
		if [ "${#open[@]}" -eq 0 ]; then
			pass "openers.bus.$p" "keyring, services, settings, file manager and \"open\" closed"
		else
			fail "openers.bus.$p" "not refused: ${open[*]}"
		fi
	done
fi

# ---- the programs of Studio's engine: no X server ----------------------------------------------------------------
xprobe='import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect("\0/tmp/.X11-unix/X0")
    print("connected")
except PermissionError:
    print("refused")
except OSError as e:
    print("no X server", e.errno)'
free="$(as_user /usr/bin/aa-exec -p osint-studio -- /usr/bin/python3 -I -c "$xprobe" 2>&1 | tail -n1)"
# through a shell: only the second program follows the rules of the profile (see 73-watch.sh)
# shellcheck disable=SC2016 # $1 expands in the probed shell
held="$(as_user /usr/bin/aa-exec -p osint-studio -- /bin/sh -c '/usr/bin/prlimit --core=0 -- /usr/bin/python3 -I -c "$1"; exit' sh "$xprobe" 2>&1 | tail -n1)"
case "$free/$held" in
	connected/refused) pass openers.studio_tools "external programs of Studio cannot reach the screen and keyboard" ;;
	"no X server"*) skip openers.studio_tools "no X server on display 0" ;;
	*) fail openers.studio_tools "Studio: ${free:0:100}, its programs: ${held:0:150}" ;;
esac

# ---- the wrapper starts ------------------------------------------------------------------------------------------
out="$(as_user /usr/local/bin/mousepad --version 2>/dev/null | head -n1)"
viafox="$(as_user /usr/bin/aa-exec -p osint-firefox -- /bin/sh -c '/usr/local/bin/mousepad --version; exit' 2>/dev/null | head -n1)"
if [[ "$out" == *ousepad* && "$viafox" == "$out" ]]; then
	pass openers.wrapper "starts, also from the browser"
else
	fail openers.wrapper "from the file manager: ${out:0:150}; from the browser: ${viafox:0:150}"
fi

# ---- really open a file of each kind in the session (verification boots only: windows appear) --------------------
ids=(atril ristretto mousepad engrampa)
wait_desktop
if ! selftest_boot || ! pgrep -u "$uid" -x xfce4-session >/dev/null; then
	for p in "${ids[@]}"; do skip "openers.open.$p" "only in a verification boot with a desktop session"; done
	exit 0
fi
journalctl --sync 2>/dev/null || true
since="$(date '+%F %T')"
as_user /usr/bin/python3 -I - "$A/files" <<'P'
import sys, zipfile
d = sys.argv[1]
body = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
        b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Resources<<>>>>"]
pdf, at = b"%PDF-1.4\n", []
for i, b in enumerate(body, 1):
    at.append(len(pdf))
    pdf += b"%d 0 obj" % i + b + b"endobj\n"
x = len(pdf)
pdf += b"xref\n0 4\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % a for a in at)
pdf += b"trailer<</Size 4/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % x
open(d + "/t.pdf", "wb").write(pdf)
open(d + "/t.txt", "w").write("probe\n")
open(d + "/t.png", "wb").write(open("/usr/share/osint-os/branding/logo-64.png", "rb").read())
zipfile.ZipFile(d + "/t.zip", "w").writestr("a.txt", "probe")
P
in_session() { as_user DISPLAY=:0 XAUTHORITY="$home/.Xauthority" DBUS_SESSION_BUS_ADDRESS="unix:path=$run/bus" XDG_CURRENT_DESKTOP=XFCE \
	XDG_DATA_DIRS=/usr/share/xfce4:/usr/local/share:/usr/share GTK_IM_MODULE=fcitx "$@"; }
pid_of() { # newest process of the user that runs /usr/bin/<name>
	local d
	for d in $(pgrep -n -u "$uid" -f "^/usr/bin/$1( |\$)"); do
		[ "$(readlink "/proc/$d/exe")" != "/usr/bin/$1" ] || echo "$d"
	done
}
for p in "${ids[@]}"; do
	case "$p" in atril) f=t.pdf ;; ristretto) f=t.png ;; mousepad) f=t.txt ;; engrampa) f=t.zip ;; esac
	want=osint-viewer
	[ "$p" != engrampa ] || want=osint-archive
	in_session gio open "$A/files/$f" >/dev/null 2>&1 &
	pid=""
	for _ in $(seq 1 60); do
		pid="$(pid_of "$p")"
		[ -z "$pid" ] || break
		sleep 2
	done
	if [ -z "$pid" ]; then fail "openers.open.$p" "did not start"; continue; fi
	sleep 15
	label="$(tr -d '\0' <"/proc/$pid/attr/apparmor/current" 2>/dev/null)"
	# shellcheck disable=SC2012 # names of our own folders
	seen="$(ls -A "/proc/$pid/root$home/cases" 2>&1 | tr '\n' ' ')"
	bad=()
	[ -d "/proc/$pid" ] || bad+=("ended by itself")
	[ "$label" = "$want (enforce)" ] || bad+=("runs as ${label:-?}")
	[ "$seen" = "${A##*/} " ] || bad+=("sees in ~/cases: ${seen:0:100}")
	[ "$(readlink "/proc/$pid/ns/net")" != "$(readlink /proc/1/ns/net)" ] || bad+=("has the network of the system")
	if (: >"/proc/$pid/root$A/evidence/x") 2>/dev/null; then bad+=("can change evidence"); fi
	if [ "${#bad[@]}" -eq 0 ]; then
		pass "openers.open.$p" "$want, sees only the case of its file, no network"
	else
		fail "openers.open.$p" "$(IFS=';'; echo "${bad[*]}")"
	fi
	kill "$pid" 2>/dev/null
	sleep 1
done
# What the profiles refused while our own harmless files were open: a gap to look at, or needless noise.
journalctl --sync 2>/dev/null || true
den="$(journalctl -b --since "$since" --no-pager -o cat 2>/dev/null | grep 'apparmor="DENIED"' \
	| grep -E '(profile|label)="osint-(viewer|archive|metadata|thumbnailer)' \
	| grep -oE '(operation|profile|label|name|path|interface|member|requested_mask|mask)="[^"]*"' \
	| awk '/^operation=/ { if (l) print l; l = "" } { l = l $0 " " } END { if (l) print l }' | sort -u || true)"
if [ -z "$den" ]; then
	pass openers.denials "nothing refused while opening one file of each kind"
else
	info openers.denials "$(wc -l <<<"$den") kinds of refused access while opening harmless files, first: $(head -n 4 <<<"$den" | tr '\n' ';' | cut -c1-400)"
fi
