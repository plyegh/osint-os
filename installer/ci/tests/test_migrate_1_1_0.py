"""installer/update/migrations/1.1.0/migrate.sh on made-up systems (role 9). Offline, no root: the real script with its
paths in a temporary directory, and stand-ins for systemctl, pkill, udevadm, apt-mark and dpkg-query."""
# ruff: noqa: E501 - lists of paths, command lines
import re
import subprocess
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
MIGRATE = REPO / "installer/update/migrations/1.1.0/migrate.sh"
HOOK = REPO / "os/overlay/hooks/0930-osint-accounts.hook.chroot"
CHROOT = REPO / "os/overlay/includes.chroot"
# apply.sh takes no other paths from "files"
PATH_FORM = re.compile(r"^(etc|usr|var/lib/osint-os)/[A-Za-z0-9._/@+-]+$")


class Machine:
    def __init__(self, base: Path, migrate: Path = MIGRATE):
        self.root, self.bin, self.log = base / "root", base / "bin", base / "log"
        (self.root / "etc/systemd/system").mkdir(parents=True)
        self.bin.mkdir()
        self.enabled = False
        text = migrate.read_text()
        text = re.sub(r"(?<![\w}*])/(?=etc/)", f"{self.root}/", text)
        text = re.sub(r'"/\$(f|FOLDERS)"', lambda m: f'"{self.root}/${m[1]}"', text)
        text = re.sub(r"\$\{(f|POLICY)#/\}", lambda m: f"${{{m[1]}#{self.root}/}}", text)
        self.script = base / "migrate.sh"
        self.script.write_text(text)

    def run(self, phase: str) -> str:
        for name in ("systemctl", "pkill", "udevadm"):
            (self.bin / name).write_text(f'#!/bin/bash\necho "{name} $*" >>"{self.log}"\n'
                                         f'[ "$1" != is-enabled ] || exit {0 if self.enabled else 1}\nexit 1\n')
            (self.bin / name).chmod(0o755)
        for name, body in (("apt-mark", f'echo "apt-mark $*" >>"{self.log}"'), ("dpkg-query", 'case "$4" in fcitx5-*|python3-gi-cairo) echo installed ;; *) exit 1 ;; esac')):
            (self.bin / name).write_text(f"#!/bin/bash\n{body}\n")
            (self.bin / name).chmod(0o755)
        r = subprocess.run(["bash", str(self.script), phase], env={"PATH": f"{self.bin}:/usr/bin:/bin"}, capture_output=True,
                           text=True, check=False, timeout=60)
        assert r.returncode == 0, r.stderr
        return r.stdout

    def tree(self) -> dict[str, str]:
        return {str(p.relative_to(self.root)): str(p.readlink()) if p.is_symlink() else "file"
                for p in self.root.rglob("*") if p.is_symlink() or p.is_file()}


START = re.search(r"START=\((.*?)\)", MIGRATE.read_text(), re.DOTALL)[1].split()
FOLDERS = "etc/xdg/autostart/user-dirs-update-gtk.desktop"
MASKS = re.search(r"MASKS=\((.*?)\)", MIGRATE.read_text(), re.DOTALL)[1].split()


@pytest.fixture(params=["new", "by hand"])
def machine(tmp_path, request):
    m = Machine(tmp_path)
    if request.param == "by hand":
        for f in START:
            (m.root / f).parent.mkdir(parents=True, exist_ok=True)
            (m.root / f).write_text("x")
        (m.root / FOLDERS).write_text("x")
        links = ("etc/rc2.d/S01spice-vdagent", "etc/rc0.d/K01spice-vdagent", "etc/systemd/system/sockets.target.wants/spice-vdagentd.socket")
        for f in links:
            (m.root / f).parent.mkdir(parents=True, exist_ok=True)
            (m.root / f).symlink_to("../x")
        (m.root / "etc/rc2.d/S01other").symlink_to("../init.d/other")
    return m


def test_ends_off_and_says_what_it_changes(machine):
    before = machine.tree()
    named = machine.run("files").splitlines()
    assert all(PATH_FORM.match(f) for f in named)
    machine.run("apply")
    after = machine.tree()
    assert {f: after.get(f) for f in MASKS} == dict.fromkeys(MASKS, "/dev/null")
    assert set(after) - set(MASKS) == set(before) & {"etc/rc2.d/S01other"}
    assert {f for f in before | after if before.get(f) != after.get(f)} <= set(named)
    log = machine.log.read_text()
    assert "pkill -x spice-vdagent\n" in log and "daemon-reload" in log
    machine.run("apply")                    # again: the same
    assert machine.tree() == after
    machine.run("undo")


def test_a_second_run_leaves_the_choice_of_the_user(machine):
    machine.enabled = True
    machine.run("apply")
    assert "pkill" not in machine.log.read_text()


def test_the_lists_are_the_same_everywhere():
    """Image, update, self-test and dpkg."""
    hook = HOOK.read_text()
    check = (CHROOT / "usr/lib/osint-os/selftest/checks.d/80-privacy.sh").read_text()
    final = (REPO / "os/overlay/hooks/zz-osint-final-assert.hook.chroot").read_text()
    dpkg = [line.split("=", 1)[1] for line in (CHROOT / "etc/dpkg/dpkg.cfg.d/osint-os").read_text().splitlines()
            if line.startswith("path-exclude=")]
    for f in START:
        assert f"/{f}" in hook, f
        assert any(Path(f"/{f}").match(p) for p in dpkg), f
        # units are masked in /etc: that is checked instead
        assert f"/{f}" in check or f.startswith(("usr/lib/systemd/system/", "usr/lib/systemd/user/spice")), f
    for f in MASKS:
        unit = f.removeprefix("etc/systemd/")
        assert unit in hook and unit in check and unit in final, f


def test_packages_stay_although_nothing_else_needs_them(machine):
    machine.run("after-removal")
    assert machine.log.read_text() == "apt-mark manual fcitx5-frontend-qt6\n"       # the other one is not installed here


def test_the_question_about_folders_is_gone_everywhere():
    """Image, update, self-test and dpkg."""
    for f in ("os/overlay/hooks/0915-osint-desktop.hook.chroot", "os/overlay/hooks/zz-osint-final-assert.hook.chroot",
              "os/overlay/includes.chroot/usr/lib/osint-os/selftest/checks.d/85-desktop.sh"):
        assert f"/{FOLDERS}" in (REPO / f).read_text(), f
    assert f"path-exclude=/{FOLDERS}\n" in (CHROOT / "etc/dpkg/dpkg.cfg.d/osint-os").read_text()
    ours = CHROOT / "etc/xdg/autostart/osint-folders.desktop"
    program = CHROOT / re.search(r"^Exec=/(\S+)$", ours.read_text(), re.MULTILINE)[1]
    assert program.stat().st_mode & 0o111


@pytest.mark.parametrize(("made", "bookmarks", "started"), [
    ("en_US", False, "en_US.UTF-8"), ("ko_KR", False, "ko_KR.UTF-8"), ("C", False, "C.UTF-8"),
    ("en_US", True, None), ("de_DE", False, None), ("", False, None), (None, False, None), ("$(id)", False, None)])
def test_folders_are_shown_in_the_language_they_were_made_in(tmp_path, made, bookmarks, started):
    conf = tmp_path / ".config"
    (conf / "gtk-3.0").mkdir(parents=True)
    if made is not None:
        (conf / "user-dirs.locale").write_text(made)
    if bookmarks:
        (conf / "gtk-3.0/bookmarks").write_text("")
    text = (CHROOT / "usr/lib/osint-os/folder-bookmarks").read_text()
    assert text.count("exec /usr/bin/xdg-user-dirs-gtk-update") == 1
    text = text.replace("exec /usr/bin/xdg-user-dirs-gtk-update", "exec printenv LC_ALL")
    r = subprocess.run(["sh", "-c", text], env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "LANG": "ko_KR.UTF-8"},
                       capture_output=True, text=True, check=False, timeout=20)
    assert (r.returncode, r.stdout) == (0, f"{started}\n" if started else ""), r.stderr


# ------------------------------------------------------------------------------ policy.toml
POLICY = "etc/osint-os/policy.toml"
TODAY = (CHROOT / POLICY).read_text()
IMAGES = re.search(r'(?m)^# The case setting "AI may see pictures".*\n(?:#.*\n)*allow_ai_images = true\n', TODAY)[0]
AS_1_5_0 = TODAY.replace('"write_summary", ', "")        # 1.4.0 had the same
AS_1_3_0 = AS_1_5_0.replace('"leads", ', "")
AS_1_2_0 = AS_1_3_0.replace('"look", ', "").replace(IMAGES, "")
NOW = AS_1_2_0.replace('"record", ', "")        # as 1.1.0 had it; "record" came with 1.2.0
# as 1.0.0 and 1.0.1 had it
OLD = """# OSINT OS — AI gateway policy (role 11). Safest defaults. Read by osint-gatewayd and Studio.
[gateway]
# Highest collection level an AI may run WITHOUT a human approval: passive | direct | active.
level_max = "passive"
allow_direct = false
allow_active = false
# Approved direct runs also need an in-scope target (active always does).
direct_requires_scope = true
# Limits
max_calls_per_minute = 30          # per AI actor (mcp:<client> / ai:<provider>)
max_run_modules = 20               # modules per run / pivot
max_pending_approvals = 5          # per actor and case (approval-fatigue guard)
approval_ttl_seconds = 900         # an approval must be used within 15 min, once
run_timeout_seconds = 900
chat_max_steps = 8                 # provider <-> tool round trips per Studio chat turn
max_result_chars = 200000
max_string_chars = 4000
max_items = 200
# Tools exposed to AI clients (MCP + Studio function calling). Remove entries to disable.
tools = ["detect", "suggest", "list_modules", "case_list", "case_create", "run_passive",
         "pivot_passive", "graph_query", "entity_get", "findings", "changes", "report", "request_active", "run_approved"]
# LLM providers Studio may use. Ollama is local; the others receive case data and are only
# used for cases with "allow external LLM" enabled.
providers = ["anthropic", "openai", "xai", "ollama"]
# A case created BY an external agent (Claude Code / Codex / Grok) is usable by that agent.
ai_created_cases_allow_external_llm = true
"""


def values(text: str) -> dict:
    data = tomllib.loads(text)
    data = data.get("gateway", data)
    return data | ({"tools": sorted(data["tools"])} if "tools" in data else {})


def merged(m: Machine, text: str) -> tuple[str, str]:
    f = m.root / POLICY
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_bytes(text.encode())
    f.chmod(0o640)
    said = m.run("apply")
    once = f.read_bytes()
    assert f.stat().st_mode & 0o777 == 0o640 and [p.name for p in f.parent.iterdir()] == ["policy.toml"]
    assert "osint-os/policy.toml" not in m.run("apply") and f.read_bytes() == once      # again: the same, and silent
    return once.decode(), said


@pytest.fixture
def pc(tmp_path):
    return Machine(tmp_path)


def test_an_old_policy_ends_like_a_new_one(pc):
    text, _ = merged(pc, OLD)
    assert values(text) == values(NOW)
    assert set(OLD.splitlines()) - set(text.splitlines()) == {
        line for line in OLD.splitlines() if line.startswith(("max_calls_per_minute", "chat_max_steps", '         "pivot'))}
    assert text.index("direct_requires_scope") < text.index("allow_ai_web = true") < text.index("max_calls_per_minute")


def test_the_new_policy_is_left_alone(pc):
    assert merged(pc, NOW) == (NOW, "")


def test_no_policy_stays_no_policy(pc):
    pc.run("apply")
    assert not (pc.root / POLICY).exists()


@pytest.mark.parametrize(("old", "new", "kept"), [
    ("max_calls_per_minute = 30 ", "max_calls_per_minute = 10 ", {"max_calls_per_minute": 10}),
    ("chat_max_steps = 8 ", "chat_max_steps = 4 ", {"chat_max_steps": 4}),
    ("allow_direct = false", "allow_direct = true   # mine", {"allow_direct": True}),
    ("max_items = 200\n", "max_items = 200\nmax_page_chars = 500\n", {"max_page_chars": 500}),
    ('providers = ["anthropic", "openai", "xai", "ollama"]', 'providers = ["ollama"]', {"providers": ["ollama"]}),
    ("ai_created_cases_allow_external_llm = true", "ai_created_cases_allow_external_llm = false",
     {"ai_created_cases_allow_external_llm": False}),
    ("direct_requires_scope = true\n", "", {}),
])
def test_what_the_administrator_changed_stays(pc, old, new, kept):
    assert OLD.count(old) == 1
    text, said = merged(pc, OLD.replace(old, new))
    want = values(NOW) | kept
    if not kept:
        del want["direct_requires_scope"]
    assert values(text) == want and new in text and "please" not in said


@pytest.mark.parametrize("gone", ["run_passive", "report", "findings", "request_active"])
def test_fewer_tools_mean_no_new_way_to_the_internet(pc, gone):
    text, said = merged(pc, re.sub(f'"{gone}",\\s', "", OLD))
    got = values(text)
    assert got["allow_ai_web"] is False and "open_page" not in got["tools"] and gone not in got["tools"]
    assert "allow_ai_web = false" in said and "open_page, allow" not in said


def test_the_tools_of_older_releases_are_not_fewer_tools(pc):
    text, _ = merged(pc, OLD.replace('"findings", "changes", ', "").replace("max_items = 200", "max_items = 100"))
    got = values(text)
    assert got["allow_ai_web"] is True and "open_page" in got["tools"] and "findings" not in got["tools"] and got["max_items"] == 100


@pytest.mark.parametrize("change", [
    lambda t: t.replace("\n", "\r\n"),
    lambda t: t.replace('"', "'").replace("# used for cases with 'allow", "# 'pivot_passive' max_calls_per_minute = 30 'allow"),
    lambda t: "\n".join(line for line in t.splitlines() if line.strip() != "[gateway]") + "\n",
    lambda t: '[gateway]\ntools=["pivot_passive"]\n'.replace('["pivot_passive"]', str(re.findall(r'"([a-z_]+)"', t[t.index("tools ="):t.index("# LLM")])).replace("'", '"')),
    lambda t: t + "\n[other]\nmax_calls_per_minute = 30\nallow_direct = false\n",
])
def test_other_ways_to_write_it(pc, change):
    text, said = merged(pc, change(OLD))
    got = values(text)
    assert got["allow_ai_web"] is True and got["max_page_chars"] == 12000 and "open_page" in got["tools"]
    assert got.get("max_calls_per_minute", 60) == 60 and "please" not in said
    assert "[other]" not in text or tomllib.loads(text)["other"] == {"max_calls_per_minute": 30, "allow_direct": False}
    assert text.count("\r\n") in (0, text.count("\n"))


@pytest.mark.parametrize("text", ["[gateway\n", "gateway = 1\n", 'gateway = { level_max = "passive" }\n'])
def test_what_cannot_be_changed_is_said_and_left(pc, text):
    after, said = merged_once(pc, text)
    assert after == text and said.startswith("note: ")


def merged_once(m: Machine, text: str) -> tuple[str, str]:
    f = m.root / POLICY
    f.parent.mkdir(parents=True)
    f.write_text(text)
    said = m.run("apply")
    return f.read_text(), said


def test_a_link_is_not_replaced(pc):
    (pc.root / "etc/osint-os").mkdir()
    (pc.root / "mine.toml").write_text(OLD)
    (pc.root / POLICY).symlink_to(pc.root / "mine.toml")
    assert "not a plain file" in pc.run("apply")
    assert (pc.root / POLICY).is_symlink() and (pc.root / "mine.toml").read_text() == OLD
