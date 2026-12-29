#!/bin/bash
# OSINT OS 1.2.0 -> 1.3.0 (role 9). Phases: ../README.
# No build hook changed. Two things that a file copy does not do:
#  * policy.toml: apply.sh replaces it where nobody changed it. A changed one gets the new tool "look" and the setting
#    allow_ai_images here
#  * python3-gi-cairo is in the package list now (the picture of a web page needs it). The images before have it as a
#    dependency of mat2. after_removal marks it as wanted, because "osint update" runs autoremove. Where it is
#    missing, apply.sh installs it from Kali
# osint-gatewayd.service (MemoryMax, OOMPolicy) is a file of the overlay. It belongs to the session of the user: the
# gateway that runs now keeps its old limits until the restart that apply.sh asks for.
set -euo pipefail

POLICY=/etc/osint-os/policy.toml
WANTED=(python3-gi-cairo)

files() {
	printf '%s\n' "${POLICY#/}"
}

# policy: as in 1.1.0, text that is changed in one place at a time, read again with a TOML parser and only taken when
# nothing else changed. "look" shows an AI the pictures of a case. A list of tools that the administrator made shorter
# gets it only when the AI still reads whole cases; else allow_ai_images is false, too.
policy() {
	[ -e "$POLICY" ] || return 0
	/usr/bin/python3 -I - "$POLICY" <<'PY' || echo "note: $POLICY was not changed; compare it with $POLICY.dpkg-dist"
import copy, os, re, sys, tomllib
path = sys.argv[1]
FIRST = {"detect", "suggest", "list_modules", "case_list", "case_create", "run_passive", "pivot_passive", "graph_query",
         "entity_get", "report", "request_active", "run_approved"}
SHIPPED = [FIRST, FIRST | {"findings"}, FIRST | {"findings", "changes"}]        # 0.1.0, later, 1.0.0
SHIPPED += [s | {"open_page"} for s in SHIPPED]                                 # 1.1.0, and older lists it has updated
SHIPPED += [s | {"record"} for s in SHIPPED]                                    # the same with 1.2.0
READ = {"list_modules", "case_list", "graph_query", "entity_get", "findings", "changes", "report"}
NEW = '''# Added by the update to OSINT OS 1.3.0. The case setting "AI may see pictures" (off in every new case, only the
# investigator sets it) lets an AI see the photos and screenshots of a case (look). What is written in a picture, an
# identity number too, cannot be hidden from it. false: that setting has no effect on this computer.%s
allow_ai_images = %s
'''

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
        pair = [read(text), copy.deepcopy(want)]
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
tools = gateway(want).get("tools")
if tools is not None and (not isinstance(tools, list) or not all(isinstance(t, str) for t in tools)):
    leave("tools is not a list of names")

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

chosen = gateway(want).get("allow_ai_images")       # there already: somebody's choice, or this step ran before
narrowed = False
if tools is not None and "look" not in tools:       # without a list the gateway uses its own, which has it
    have = set(tools)
    narrowed = have not in SHIPPED and not have >= READ
    if not narrowed:
        step('the tool "look"', lambda g: g["tools"].append("look"),
             [text[:m.end()] + ', "look"' + text[m.end():] for name in ("open_page", "pivot_passive", "case_list")
              for m in re.finditer(rf"[\"']{name}[\"']", text)])
if chosen is None:
    allow = not narrowed
    why = "" if allow else "\n# It is false because the list of tools below was made shorter here: true, and look in that list, allow it."
    step(f"allow_ai_images = {str(allow).lower()}", lambda g: g.update(allow_ai_images=allow),
         put(NEW % (why, str(allow).lower()), "allow_ai_web", "direct_requires_scope", "allow_active", "allow_direct", "level_max"))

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
if narrowed and chosen is not False:
    print(f'note: {path}: the new tool "look" (an AI sees the pictures of a case, if the case allows it) was not added, '
          'because the list of tools was made shorter here. To allow it, put "look" into that list and set allow_ai_images = true')
if failed:
    leave(f"please add by hand: {', '.join(failed)}")
PY
}

after_removal() {
	local p
	for p in "${WANTED[@]}"; do
		if [ "$(dpkg-query -W -f '${db:Status-Status}' "$p" 2>/dev/null)" = installed ]; then apt-mark manual "$p" >/dev/null; fi
	done
}

case "${1:-}" in
	files) files ;;
	apply) policy ;;
	after-removal) after_removal ;;
	check|wanted|settings|undo|before-removal|user) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
