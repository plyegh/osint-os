#!/bin/bash
# OSINT OS 1.0.1 -> 1.1.0 (role 3). Phases: ../README.
# Hook 0930: spice-vdagent (clipboard with the host) is in the image, off, and only our own unit starts it (HARDENING #30).
# The package comes from Kali (package list), or somebody installed it before by hand: then it was made to start by
# itself, or was started. Either way it ends as in a new image: off, until the user turns it on (menu "Clipboard
# sharing"). gir1.2-vte-2.91, fcitx5-frontend-qt6 and libgtk-3-bin are only packages. Hook 0905 keeps the last two from
# "autoremove": after_removal here. Hook 0915: the question about renaming the standard folders (osint-folders.desktop).
# Hooks 0500 and 0900: modes, set by apply.sh; 0920: the profiles are loaded by apply.sh; 0950: checksums, by apply.sh;
# zz: checks of the image. Files that apply.sh brings by itself: sudoers osint-ai and osint-clipboard, the AI launcher,
# osint-clipboard.service (nothing enables it).
# policy.toml: apply.sh replaces it where nobody changed it, and leaves a changed one. That one gets what is new here.
set -euo pipefail

POLICY=/etc/osint-os/policy.toml
FOLDERS=etc/xdg/autostart/user-dirs-update-gtk.desktop
WANTED=(fcitx5-frontend-qt6 libgtk-3-bin)

# the package's own ways to start (the same list: hook 0930); dpkg.cfg.d/osint-os keeps them away from now on
START=(etc/init.d/spice-vdagent etc/xdg/autostart/spice-vdagent.desktop usr/share/gdm/greeter/autostart/spice-vdagent.desktop
	usr/lib/udev/rules.d/70-spice-vdagentd.rules usr/lib/systemd/system/spice-vdagent.service
	usr/lib/systemd/system/spice-vdagentd.service usr/lib/systemd/system/spice-vdagentd.socket
	usr/lib/systemd/user/spice-vdagent.service usr/lib/systemd/user/graphical-session.target.wants/spice-vdagent.service)
MASKS=(etc/systemd/system/spice-vdagent.service etc/systemd/system/spice-vdagentd.service etc/systemd/system/spice-vdagentd.socket
	etc/systemd/user/spice-vdagent.service)

rc_links() { # start links of the old kind, and what "systemctl enable" may have left
	local f
	for f in /etc/rc?.d/[SK]??spice-vdagent /etc/systemd/system/*.wants/spice-vdagent*.{service,socket} \
		/etc/systemd/user/*.wants/spice-vdagent.service; do
		[ ! -L "$f" ] || printf '%s\n' "${f#/}"
	done
}

files() {
	printf '%s\n' "${START[@]}" "${MASKS[@]}" "${POLICY#/}" "$FOLDERS"
	rc_links
}

# policy: brings a policy.toml that the administrator changed to 1.1.0. Edited as text, so comments stay; every step is
# read again with a TOML parser and only taken when nothing else changed. A limit that still has the value of the
# release before was not the administrator's choice and gets the new one. Whoever took tools away from the AI gets no
# new way for it to the internet: open_page is not added there, and allow_ai_web is false.
# With allow_ai_web in it, the file is left alone: a second run changes nothing.
policy() {
	[ -e "$POLICY" ] || return 0
	/usr/bin/python3 -I - "$POLICY" <<'PY' || echo "note: $POLICY was not changed; compare it with $POLICY.dpkg-dist"
import copy, os, re, sys, tomllib
path = sys.argv[1]
FIRST = {"detect", "suggest", "list_modules", "case_list", "case_create", "run_passive", "pivot_passive", "graph_query",
         "entity_get", "report", "request_active", "run_approved"}
SHIPPED = (FIRST, FIRST | {"findings"}, FIRST | {"findings", "changes"})        # 0.1.0, later, 1.0.0
LIMITS = {"max_calls_per_minute": (30, 60), "chat_max_steps": (8, 30)}
NEW = '''# Added by the update to OSINT OS 1.1.0. The case setting "AI may open web pages" (off in every new case, only the
# investigator sets it) lets an AI read public pages (open_page) and run modules that visit the target or look its name
# up, without an approval for each. false: that setting has no effect on this computer.%s
allow_ai_web = %s
'''
PAGE = "max_page_chars = 12000             # text of a web page in one answer; the AI asks for the rest\n"

def leave(why):
    print(f"note: {path}: {why}")
    sys.exit(0)
if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > 200_000:
    leave("not a plain file of a normal size")
def gateway(data):
    return data.get("gateway", data)
def read(text):
    return tomllib.loads(text.replace("\r\n", "\n"))
def same(text, want):       # the order of the tools means nothing
    try:
        got = read(text)
        pair = [copy.deepcopy(got), copy.deepcopy(want)]
        for d in pair:
            if isinstance(gateway(d).get("tools"), list):
                gateway(d)["tools"].sort()
        return pair[0] == pair[1]
    except (ValueError, TypeError, AttributeError):
        return False
try:
    with open(path, encoding="utf-8", newline="") as f:
        text = f.read()
    want = read(text)
except ValueError:
    leave("not valid TOML, so the gateway uses its defaults instead")
if not isinstance(gateway(want), dict):
    leave("[gateway] is not a table")
if "allow_ai_web" in gateway(want):
    sys.exit(0)

done, failed = [], []
def step(name, change, candidates):
    global text, want
    new = copy.deepcopy(want)
    change(gateway(new))
    for c in candidates:
        if same(c, new):
            text, want = c, new
            done.append(name)
            return
    failed.append(name)
def put(block, *after):     # below one of these settings, else at the start of the table or of the file
    block = block.replace("\n", "\r\n") if "\r\n" in text else block
    places = [m.end() for key in after for m in re.finditer(rf"(?m)^[ \t]*{key}[ \t]*=.*\n", text)]
    places += [m.end() for m in re.finditer(r"(?m)^[ \t]*\[gateway\].*\n", text)] + [0]
    return [text[:p] + block + text[p:] for p in places]

for key, (old, new) in LIMITS.items():
    if gateway(want).get(key) == old and type(gateway(want)[key]) is int:
        step(f"{key} = {new}", lambda g, k=key, n=new: g.update({k: n}),
             [text[:m.end(1)] + str(new) + text[m.end():]
              for m in re.finditer(rf"(?m)^([ \t]*{key}[ \t]*=[ \t]*){old}\b", text)])
if "max_page_chars" not in gateway(want):
    step("max_page_chars", lambda g: g.update(max_page_chars=12000), put(PAGE, "max_items", "max_string_chars"))
tools = gateway(want).get("tools")
narrowed = False
if isinstance(tools, list) and "open_page" not in tools:
    have = {t for t in tools if isinstance(t, str)}
    narrowed = have not in SHIPPED and not have >= SHIPPED[-1]
    if not narrowed:
        step("open_page", lambda g: g["tools"].append("open_page"),
             [text[:m.end()] + ', "open_page"' + text[m.end():] for m in re.finditer(r"[\"']pivot_passive[\"']", text)]
             + [text[:m.end()] + '"open_page", ' + text[m.end():] for m in re.finditer(r"(?m)^[ \t]*tools[ \t]*=[ \t]*\[", text)])
allow = not narrowed
why = "" if allow else "\n# It is false because the list of tools below was made shorter here: true, and open_page in that list, allow it."
step(f"allow_ai_web = {str(allow).lower()}", lambda g: g.update(allow_ai_web=allow),
     put(NEW % (why, str(allow).lower()), "direct_requires_scope", "allow_active", "allow_direct", "level_max"))

if done:
    st = os.stat(path)
    tmp = os.path.join(os.path.dirname(path), ".osint-new")
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        os.fchown(f.fileno(), st.st_uid, st.st_gid)
        os.fchmod(f.fileno(), st.st_mode & 0o7777)
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    print(f"note: your {path} stays; new in it: {', '.join(done)}")
if failed:
    leave(f"please add by hand: {', '.join(failed)}")
PY
}

reload() {
	systemctl daemon-reload 2>/dev/null || true
	udevadm control --reload 2>/dev/null || true
}

apply() {
	local f
	systemctl stop spice-vdagentd.socket spice-vdagentd.service 2>/dev/null || true
	# not when the update runs a second time and the user has turned it on in between
	if ! systemctl is-enabled --quiet osint-clipboard.service 2>/dev/null; then
		pkill -x spice-vdagent 2>/dev/null || true
		pkill -x spice-vdagentd 2>/dev/null || true
	fi
	while IFS= read -r f; do rm -f -- "/$f"; done < <(rc_links)
	for f in "${START[@]}"; do rm -f -- "/$f"; done
	rm -f -- "/$FOLDERS"
	policy
	mkdir -p /etc/systemd/user
	for f in "${MASKS[@]}"; do ln -sfn /dev/null "/$f"; done
	reload
}

# after_removal: both may be there as somebody's dependency only, and "osint update" runs autoremove
after_removal() {
	local p
	for p in "${WANTED[@]}"; do
		if [ "$(dpkg-query -W -f '${db:Status-Status}' "$p" 2>/dev/null)" = installed ]; then apt-mark manual "$p" >/dev/null; fi
	done
}

case "${1:-}" in
	files|apply) "$1" ;;
	undo) reload ;;
	after-removal) after_removal ;;
	check|wanted|settings|before-removal|user) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
