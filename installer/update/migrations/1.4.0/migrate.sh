#!/bin/bash
# OSINT OS 1.3.0 -> 1.4.0 (role 9). Phases: ../README.
# No build hook, package or service changed. One thing that a file copy does not do:
#  * policy.toml: apply.sh replaces it where nobody changed it. A changed one gets the new tool "leads" here
set -euo pipefail

POLICY=/etc/osint-os/policy.toml

files() {
	printf '%s\n' "${POLICY#/}"
}

# policy: as in 1.3.0, text that is changed in one place, read again with a TOML parser and only taken when nothing else
# changed. "leads" lists what in a case nobody has looked at yet; it only reads the case. A list of tools that the
# administrator made shorter gets it only when the AI still reads whole cases.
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
SHIPPED += [s | {"look"} for s in SHIPPED]                                      # the same with 1.3.0
READ = {"list_modules", "case_list", "graph_query", "entity_get", "findings", "changes", "report"}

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

def add(name, *after):      # behind one of these names
    global text
    new = copy.deepcopy(want)
    gateway(new)["tools"].append(name)
    for m in (m for other in after for m in re.finditer(rf"[\"']{other}[\"']", text)):
        candidate = f'{text[:m.end()]}, "{name}"{text[m.end():]}'
        if same(candidate, new):
            text = candidate
            return True
    return False

if tools is None or "leads" in tools:       # without a list the gateway uses its own, which has it
    sys.exit(0)
have = set(tools)
if have not in SHIPPED and not have >= READ:
    print(f'note: {path}: the new tool "leads" (what in a case nobody has looked at yet) was not added, '
          'because the list of tools was made shorter here. To allow it, put "leads" into that list')
    sys.exit(0)
if not add("leads", "graph_query", "entity_get", "case_list"):
    leave('please add by hand: the tool "leads"')
st = os.stat(path)
tmp = os.path.join(os.path.dirname(path), ".osint-new")
with open(tmp, "w", encoding="utf-8", newline="") as f:
    os.fchown(f.fileno(), st.st_uid, st.st_gid)
    os.fchmod(f.fileno(), st.st_mode & 0o7777)
    f.write(text)
    f.flush()
    os.fsync(f.fileno())
os.replace(tmp, path)
print(f'note: your {path} stays; new in it: the tool "leads"')
PY
}

case "${1:-}" in
	files) files ;;
	apply) policy ;;
	check|wanted|settings|undo|before-removal|after-removal|user) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
