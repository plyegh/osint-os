#!/bin/bash
# OSINT OS 1.1.0 -> 1.2.0 (role 9). Phases: ../README.
# No build hook changed and no package comes or goes. Two things that a file copy does not do:
#  * policy.toml: apply.sh replaces it where nobody changed it. A changed one gets the new tool "record" here
#  * the settings of Claude Code and Codex in the home of osint-ai, which hook 0940 makes from the templates in a new
#    image. Not even the update to 1.1.0 renewed them, so its change (WebFetch refused) comes along now. The web search
#    of the program is no longer a rule there: ai/launch allows it for a case with "AI may open web pages"
# These settings change in "before-removal", after the point of no return: a failed update leaves them as they were.
set -euo pipefail

POLICY=/etc/osint-os/policy.toml
AI=osint-ai
AI_HOME=/var/lib/osint-ai
TEMPLATES=/usr/lib/osint-os/ai/templates/osint-ai

files() {
	printf '%s\n' "${POLICY#/}"
}

# policy: as in 1.1.0, text that is changed in one place, read again with a TOML parser and only taken when nothing
# else changed. "record" writes the conclusions of an AI into the case, marked as its own. A list of tools that the
# administrator made shorter gets it only when the AI still reads whole cases and still brings something into them.
policy() {
	[ -e "$POLICY" ] || return 0
	/usr/bin/python3 -I - "$POLICY" <<'PY' || echo "note: $POLICY was not changed; compare it with $POLICY.dpkg-dist"
import copy, os, re, sys, tomllib
path = sys.argv[1]
FIRST = {"detect", "suggest", "list_modules", "case_list", "case_create", "run_passive", "pivot_passive", "graph_query",
         "entity_get", "report", "request_active", "run_approved"}
SHIPPED = [FIRST, FIRST | {"findings"}, FIRST | {"findings", "changes"}]        # 0.1.0, later, 1.0.0
SHIPPED += [s | {"open_page"} for s in SHIPPED]                                 # 1.1.0, and older lists it has updated
READ = {"list_modules", "case_list", "graph_query", "entity_get", "findings", "changes", "report"}
COLLECT = {"run_passive", "pivot_passive", "open_page"}

def leave(why):
    print(f"note: {path}: {why}")
    sys.exit(0)
if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > 200_000:
    leave("not a plain file of a normal size")
def gateway(data):
    return data.get("gateway", data)
def read(text):
    return tomllib.loads(text.replace("\r\n", "\n"))
try:
    with open(path, encoding="utf-8", newline="") as f:
        text = f.read()
    want = read(text)
except ValueError:
    leave("not valid TOML, so the gateway uses its defaults instead")
if not isinstance(gateway(want), dict):
    leave("[gateway] is not a table")
tools = gateway(want).get("tools")
if tools is None:       # the gateway's own list, which has it
    sys.exit(0)
if not isinstance(tools, list) or not all(isinstance(t, str) for t in tools):
    leave("tools is not a list of names")
if "record" in tools:
    sys.exit(0)
have = set(tools)
if have not in SHIPPED and not (have >= READ and have & COLLECT):
    leave('the new tool "record" (an AI writes its conclusions into the case, marked as its own) was not added, because '
          'the list of tools was made shorter here. To allow it, put "record" into that list')

def same(new):       # the order of the tools means nothing
    try:
        got = read(new)
        goal = copy.deepcopy(want)
        gateway(goal)["tools"] = sorted([*tools, "record"])
        gateway(got)["tools"] = sorted(gateway(got)["tools"])
        return got == goal
    except (ValueError, TypeError, AttributeError, KeyError):
        return False
places = [text[:m.end()] + ', "record"' + text[m.end():] for name in ("open_page", "pivot_passive")
          for m in re.finditer(rf"[\"']{name}[\"']", text)]
places += [text[:m.end()] + '"record", ' + text[m.end():]
           for m in re.finditer(r"(?m)^[ \t]*(?:gateway\.)?tools[ \t]*=[ \t]*\[", text)]
new = next(filter(same, places), None)
if new is None:
    leave('please add by hand: "record" in the list tools')
st = os.stat(path)
tmp = os.path.join(os.path.dirname(path), ".osint-new")
with open(tmp, "w", encoding="utf-8", newline="") as f:
    os.fchown(f.fileno(), st.st_uid, st.st_gid)
    os.fchmod(f.fileno(), st.st_mode & 0o7777)
    f.write(new)
    f.flush()
    os.fsync(f.fileno())
os.replace(tmp, path)
print(f'note: your {path} stays; new in it: the tool "record"')
PY
}

# ai_settings: as osint-ai and not as root, because its programs can put links into that directory. A file that is as we
# shipped it becomes the new one. In any other (both programs write into theirs) only our own lines change: what the
# person chose stays. The sign-in is in other files (.claude.json, .credentials.json, auth.json), which nothing here opens.
ai_settings() {
	getent passwd "$AI" >/dev/null || return 0
	(cd / && setsid -w runuser -u "$AI" -- env -i HOME="$AI_HOME" PATH=/usr/bin:/bin LC_ALL=C.UTF-8 \
		timeout 60 /usr/bin/python3 -I - "$AI_HOME" "$TEMPLATES" <<'PY'
import hashlib, json, os, re, stat, sys, tomllib
home, templates = sys.argv[1:]
SHIPPED = {"b31163efe8ec044e5fe6587d1d510e6c09a5beaebdb7a1a37aeaee449f4d15f4",      # claude-settings.json until 1.0.1
           "2bf9cc23d331ac19def820db5b7fed896504c0191485646001bf84a1217d7f25",      # 1.1.0
           "5c4468d828255fff9068ef30428e48b45ef21ab8fb7c7488dd0ea19ec10b0631"}      # codex-config.toml until 1.1.0

class Leave(Exception):
    pass

def claude(text, _new):
    data = json.loads(text)
    rules = data.get("permissions") if isinstance(data, dict) else None
    if not isinstance(rules, dict) or not all(isinstance(rules.get(k, []), list) for k in ("allow", "ask", "deny")):
        raise Leave("it has no usable permissions")
    before = json.dumps(data)
    left = []
    # only from "ask", where we had put them. In "allow" or "deny" it was somebody's choice.
    # WebSearch in no list: the program asks. ai/launch allows it for a case with "AI may open web pages", and a rule
    # in "ask" would win over that
    asked = [x for x in rules.get("ask", []) if x in ("WebFetch", "WebSearch")]
    if asked:
        rules["ask"] = [x for x in rules["ask"] if x not in asked]
    if "WebFetch" not in rules.get("deny", []):
        if "WebFetch" in asked:
            rules.setdefault("deny", []).insert(0, "WebFetch")
        else:
            left.append("WebFetch is not in 'deny'")
    if "WebSearch" in rules.get("allow", []):
        left.append("WebSearch is in 'allow', so it searches the web without asking in every case")
    elif "WebSearch" in rules.get("deny", []):
        left.append("WebSearch is in 'deny', so it never searches the web")
    return (text if json.dumps(data) == before else json.dumps(data, indent=2, ensure_ascii=False) + "\n"), left

def codex(text, new):
    data = tomllib.loads(text)
    if "web_search" in data:
        return text, [] if data["web_search"] == "disabled" else ["web_search has another value, and it counts in every case"]
    old = [k for k in ("tools", "features") for n in (data.get(k) if isinstance(data.get(k), dict) else {})
           if n.startswith("web_search")]
    if old:
        return text, [f"web search is set in [{old[0]}]"]
    block = re.search(r'(?m)(?:^#.*\n)*^web_search = "disabled"\n', new)[0]
    first = re.search(r"(?m)^[ \t]*\[", text)
    # below a setting of ours, else before the first table, else at the end
    places = [m.end() for m in re.finditer(r"(?m)^check_for_update_on_startup[ \t]*=.*\n", text)]
    places += [first.start() if first else len(text), 0]
    for p in places:
        out = text[:p] + ("\n" if p and text[p - 1] != "\n" else "") + block + text[p:]
        try:
            if tomllib.loads(out) == data | {"web_search": "disabled"}:
                return out, []
        except ValueError:
            continue
    raise Leave("no place for web_search was found")

for name, template, merge in ((".claude/settings.json", "claude-settings.json", claude),
                              (".codex/config.toml", "codex-config.toml", codex)):
    path = os.path.join(home, name)
    tmp = path + ".osint-new"
    try:
        with open(os.path.join(templates, template), encoding="utf-8") as f:
            new = f.read()
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > 1_000_000:
                raise Leave("not a plain file of a normal size")
            raw = f.read(1_000_001)
        text = raw.decode("utf-8")
        out, left = (new, []) if hashlib.sha256(raw).hexdigest() in SHIPPED else merge(text, new)
        if out != text:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as f:
                f.write(out.encode("utf-8"))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
            print(f"note: new settings for the web pages and the web search of the AI program in {path}")
        for why in left:
            print(f"note: {path} stays as it is: {why}")
    except (Leave, ValueError, RecursionError, OSError) as e:
        why = e if isinstance(e, Leave) else type(e).__name__
        print(f"note: {path} was not changed ({why}); compare it with {templates}/{template}")
PY
	) | tr -cd '[:print:]\n' || echo "note: the settings of Claude Code and Codex in $AI_HOME were not renewed"
}

case "${1:-}" in
	files) files ;;
	apply) policy ;;
	before-removal) ai_settings ;;
	check|wanted|settings|undo|after-removal|user) ;;
	*) echo "unknown phase: ${1:-}" >&2; exit 2 ;;
esac
