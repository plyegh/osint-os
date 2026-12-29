"""installer/update/migrations/1.2.0/migrate.sh, and the way from 1.0.1 to 1.2.0 in one update (role 9). Offline, no
root: the real scripts with their paths in a temporary directory."""
# ruff: noqa: E501 - lists of paths, command lines
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from test_migrate_1_1_0 import CHROOT, OLD, PATH_FORM, POLICY, Machine, values
from update_harness import System

REPO = Path(__file__).resolve().parents[3]
MIGRATIONS = REPO / "installer/update/migrations"
JOIN = REPO / "installer/update/join.py"
NOW = (CHROOT / POLICY).read_text()
BEFORE = NOW.replace('"record", ', "")          # as 1.1.0 had it
TEMPLATES = "usr/lib/osint-os/ai/templates/osint-ai"
CLAUDE = (CHROOT / TEMPLATES / "claude-settings.json").read_text()
CODEX = (CHROOT / TEMPLATES / "codex-config.toml").read_text()
SETTINGS, CONFIG = ".claude/settings.json", ".codex/config.toml"


def as_shipped(claude: bool, version: str) -> str:
    if not claude:
        return re.sub(r'(?m)^# Codex\'s own web search.*\n(?:#.*\n)*web_search = "disabled"\n', "", CODEX)
    if version == "1.1.0":
        return CLAUDE.replace('      "NotebookEdit"\n', '      "NotebookEdit",\n      "WebSearch"\n')
    text = CLAUDE.replace('      "NotebookEdit"\n', '      "NotebookEdit",\n      "WebFetch",\n      "WebSearch"\n')
    return text.replace('    "deny": [\n      "WebFetch",\n', '    "deny": [\n')


def join(tmp: Path, old: str, new: str = "1.2.0", source: Path = MIGRATIONS) -> Path:
    out = tmp / "joined"
    out.mkdir()
    subprocess.run([sys.executable, "-I", str(JOIN), str(source), old, new, str(out)], check=True, timeout=60)
    return out


class Computer(Machine):
    def __init__(self, base: Path, migrate: Path):
        super().__init__(base, migrate)
        self.home = self.root / "var/lib/osint-ai"
        text = self.script.read_text()
        for path in ("/var/lib/osint-ai", f"/{TEMPLATES}"):
            assert text.count(f"={path}\n") == 1
            text = text.replace(f"={path}\n", f"={self.root}{path}\n")
        self.script.write_text(text)
        shutil.copytree(CHROOT / TEMPLATES, self.root / TEMPLATES)
        for name, body in (("getent", '[ "$*" = "passwd osint-ai" ]'), ("setsid", 'shift; exec "$@"'),
                           ("runuser", '[ "$1 $2 $3" = "-u osint-ai --" ] || exit 1; shift 3; exec "$@"')):
            (self.bin / name).write_text(f'#!/bin/bash\necho "{name} $*" >>"{self.log}"\n{body}\n')
            (self.bin / name).chmod(0o755)

    def ai(self, claude: str | None = None, codex: str | None = None) -> str:
        for name, text in ((SETTINGS, claude), (CONFIG, codex)):
            (self.home / name).parent.mkdir(parents=True, exist_ok=True)
            if text is not None:
                (self.home / name).write_text(text)
                (self.home / name).chmod(0o600)
        return self.run("before-removal")

    def policy(self, text: str) -> tuple[str, str]:
        f = self.root / POLICY
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(text.encode())
        f.chmod(0o640)
        said = self.run("apply")
        assert f.stat().st_mode & 0o777 == 0o640 and [p.name for p in f.parent.iterdir()] == ["policy.toml"]
        return f.read_bytes().decode(), said


@pytest.fixture
def pc(tmp_path):
    return Computer(tmp_path, MIGRATIONS / "1.2.0/migrate.sh")


# ------------------------------------------------------------------------------ policy.toml
def test_the_changed_policy_of_1_1_0_gets_record(pc):
    text, said = pc.policy(BEFORE.replace("max_items = 200", "max_items = 100   # mine"))
    assert text == NOW.replace("max_items = 200", "max_items = 100   # mine") and "record" in said
    assert pc.policy(text) == (text, "")            # again: the same, and silent


def test_only_the_policy_is_named_and_changed(pc):
    assert pc.run("files").splitlines() == [POLICY] and PATH_FORM.match(POLICY)
    assert pc.policy(NOW) == (NOW, "")
    (pc.root / POLICY).unlink()
    assert pc.run("apply") == "" and not (pc.root / POLICY).exists()
    no_list = re.sub(r"(?s)tools = \[.*?\]\n", "", BEFORE)
    assert pc.policy(no_list) == (no_list, "")      # the gateway's own list has it


def tools_of(text: str) -> list[str]:
    return values(text)["tools"]


@pytest.mark.parametrize("gone", [(), ("open_page",), ("findings", "changes"), ("findings", "changes", "open_page"),
                                  ("changes",), ("request_active", "run_approved"), ("run_passive",), ("detect", "case_create")])
def test_a_list_that_still_reads_gets_it(pc, gone):
    """The lists of older releases, and those without something that has nothing to do with it."""
    old = BEFORE
    for name in gone:
        old = re.sub(f'"{name}",?\\s', "", old)
    old = old.replace('"request_active", ]', '"request_active"]')
    text, said = pc.policy(old)
    assert tools_of(text) == sorted([*tools_of(old), "record"]) and "stays; new in it" in said
    assert values(text) | {"tools": 0} == values(old) | {"tools": 0}


@pytest.mark.parametrize("tools", [
    [], ["detect"], ["case_list", "graph_query", "entity_get", "findings", "changes", "report", "list_modules"],
    [t for t in tools_of(BEFORE) if t != "graph_query"], [t for t in tools_of(BEFORE) if t != "report"],
    [t for t in tools_of(BEFORE) if t not in ("run_passive", "pivot_passive", "open_page")]])
def test_a_list_made_shorter_on_purpose_stays_and_it_says_so(pc, tools):
    old = re.sub(r"(?s)tools = \[.*?\]\n", f"tools = {json.dumps(tools)}\n", BEFORE)
    text, said = pc.policy(old)
    assert text == old and "was not added" in said and said.count("\n") == 1


@pytest.mark.parametrize("change", [
    lambda t: t.replace("\n", "\r\n"), lambda t: t.replace('"', "'"),
    lambda t: t.replace("[gateway]\n", ""), lambda t: t + '\n[other]\ntools = ["open_page"]\n',
    lambda t: t.replace("# Tools exposed", '# not "open_page" or "pivot_passive": tools = [ exposed'),
    lambda t: t.replace('run_approved"]', 'run_approved",\n]')])
def test_other_ways_to_write_it(pc, change):
    old = change(BEFORE)
    text, said = pc.policy(old)
    assert values(text)["tools"] == values(NOW)["tools"] and "stays; new in it" in said
    assert text.count("\r\n") in (0, text.count("\n")) and tomllib.loads(text).get("other", {}).get("tools", ["open_page"]) == ["open_page"]


@pytest.mark.parametrize("text", ["[gateway\n", "gateway = 1\n", 'tools = "all"\n', "tools = [1]\n"])
def test_what_cannot_be_changed_is_said_and_left(pc, text):
    after, said = pc.policy(text)
    assert after == text and said.startswith("note: ")


def test_a_link_is_not_replaced(pc):
    (pc.root / "etc/osint-os").mkdir()
    (pc.root / "mine.toml").write_text(BEFORE)
    (pc.root / POLICY).symlink_to(pc.root / "mine.toml")
    assert "not a plain file" in pc.run("apply")
    assert (pc.root / POLICY).is_symlink() and (pc.root / "mine.toml").read_text() == BEFORE


# ------------------------------------------------------------------------------ Claude Code and Codex
@pytest.mark.parametrize("version", ["1.0.1", "1.1.0"])
def test_untouched_settings_become_those_of_a_new_image(pc, version):
    said = pc.ai(as_shipped(True, version), as_shipped(False, version))
    assert (pc.home / SETTINGS).read_text() == CLAUDE and (pc.home / CONFIG).read_text() == CODEX
    assert (pc.home / SETTINGS).stat().st_mode & 0o777 == 0o600 and said.count("new settings") == 2
    assert pc.run("before-removal") == ""
    assert "runuser -u osint-ai -- env -i " in pc.log.read_text()        # never as root
    assert sorted(p.name for d in (".claude", ".codex") for p in (pc.home / d).iterdir()) == ["config.toml", "settings.json"]


@pytest.mark.parametrize("version", ["1.0.1", "1.1.0"])
def test_own_settings_stay(pc, version):
    mine = json.loads(as_shipped(True, version)) | {"model": "opus", "theme": "다크"}
    mine["permissions"]["allow"].append("Bash(ls)")
    config = as_shipped(False, version).replace("[sandbox", 'model = "gpt-x"   # mine\n\n[sandbox', 1) + (
        f'\n[projects."{pc.home}/work"]\ntrust_level = "trusted"\n')
    other = {".claude.json": '{"oauthAccount": 1}', ".claude/.credentials.json": "secret", ".codex/auth.json": "secret"}
    for name, text in other.items():
        (pc.home / name).parent.mkdir(parents=True, exist_ok=True)
        (pc.home / name).write_text(text)
    before = {name: (pc.home / name).stat() for name in other}
    said = pc.ai(json.dumps(mine), config)
    got, new = json.loads((pc.home / SETTINGS).read_text()), json.loads(CLAUDE)
    assert got["model"] == "opus" and got["theme"] == "다크"
    assert set(got["permissions"].pop("allow")) == {*new["permissions"].pop("allow"), "Bash(ls)"}
    assert got["permissions"] == new["permissions"]
    text = (pc.home / CONFIG).read_text()
    assert tomllib.loads(text) == tomllib.loads(config) | {"web_search": "disabled"}
    assert [x for x in text.splitlines() if x in config.splitlines()] == config.splitlines()
    assert {name: (pc.home / name).stat() for name in other} == before and "secret" not in said
    assert pc.run("before-removal") == ""


@pytest.mark.parametrize(("place", "name"), [("deny", "WebSearch"), ("allow", "WebSearch"), ("allow", "WebFetch"), (None, "WebFetch")])
def test_a_choice_about_the_web_stays_and_is_said(pc, place, name):
    mine = json.loads(CLAUDE)
    for rules in ("allow", "ask", "deny"):
        mine["permissions"][rules] = [x for x in mine["permissions"][rules] if x != name] + [name] * (rules == place)
    said = pc.ai(json.dumps(mine), CODEX)
    assert json.loads((pc.home / SETTINGS).read_text()) == mine and f"stays as it is: {name}" in said


@pytest.mark.parametrize("own", ['web_search = "live"\n', 'web_search = "cached"\n', "[tools]\nweb_search = false\n",
                                 "[features]\nweb_search_request = true\n"])
def test_a_choice_about_the_search_of_codex_stays(pc, own):
    said = pc.ai(CLAUDE, own)
    assert (pc.home / CONFIG).read_text() == own and "stays as it is" in said


@pytest.mark.parametrize("text", ["", 'model = "x"', "[a]\nb = 1\n", "check_for_update_on_startup = false\n",
                                  'about = """\n[x]\ncheck_for_update_on_startup = 1\n"""\n[a]\n'])
def test_any_place_in_the_file_of_codex(pc, text):
    pc.ai(CLAUDE, text)
    got = tomllib.loads((pc.home / CONFIG).read_text())
    assert got == tomllib.loads(text) | {"web_search": "disabled"}


@pytest.mark.parametrize("text", ["{", "[]", '{"permissions": 1}', '{"permissions": {"ask": null}}', "[" * 100_000])
def test_broken_settings_are_left_and_said(pc, text):
    said = pc.ai(text, "= broken")
    assert (pc.home / SETTINGS).read_text() == text and (pc.home / CONFIG).read_text() == "= broken"
    assert said.count("was not changed") == 2


def test_links_and_missing_files(pc):
    (pc.root / "target").write_text(as_shipped(True, "1.1.0"))
    (pc.home / ".claude").mkdir(parents=True)
    (pc.home / SETTINGS).symlink_to(pc.root / "target")
    assert pc.run("before-removal").count("was not changed") == 2
    assert (pc.root / "target").read_text() == as_shipped(True, "1.1.0") and not (pc.home / ".codex").exists()


def test_a_computer_without_that_user_and_one_where_it_fails(pc):
    (pc.bin / "runuser").write_text("#!/bin/bash\nexit 1\n")
    assert "were not renewed" in pc.run("before-removal")
    (pc.bin / "getent").write_text("#!/bin/bash\nexit 2\n")
    assert pc.run("before-removal") == ""


def test_the_template_of_codex_still_asks_and_cannot_open_addresses():
    """Keys of codex-cli 0.175.0, the version of the lock: it refuses other values of web_search."""
    lock = json.loads((REPO / "installer/locks/ai-clis/codex/package.json").read_text())
    assert lock["dependencies"]["@openai/codex"] == "0.175.0", "check web_search again in the new version"
    config = tomllib.loads(CODEX)
    assert config["web_search"] == "disabled" and config["approval_policy"] == "on-request"
    rules = json.loads(CLAUDE)["permissions"]
    assert "WebFetch" in rules["deny"] and "WebSearch" not in rules["allow"] + rules["ask"] + rules["deny"]


def test_a_rule_that_asks_goes_and_no_rule_is_added(pc):
    """In "ask" it would win over what ai/launch allows for a case."""
    mine = json.loads(CLAUDE)
    mine["permissions"]["ask"].insert(0, "WebSearch")
    said = pc.ai(json.dumps(mine), CODEX)
    assert json.loads((pc.home / SETTINGS).read_text()) == json.loads(CLAUDE) and "new settings" in said


# ------------------------------------------------------------------------------ 1.0.1 -> 1.2.0
def test_from_1_0_1_in_one_update(tmp_path):
    joined = join(tmp_path, "1.0.1")
    assert sorted(p.name for p in joined.iterdir()) == ["migrate.sh", "remove.txt"]
    (tmp_path / "pc").mkdir()
    pc = Computer(tmp_path / "pc", joined / "migrate.sh")
    named = pc.run("files").splitlines()
    assert "etc/systemd/system/spice-vdagentd.socket" in named and named.count(POLICY) == 2     # apply.sh sorts them
    assert all(PATH_FORM.match(f) for f in named)
    text, said = pc.policy(OLD.replace("max_items = 200", "max_items = 100"))
    assert values(text) == values(NOW) | {"max_items": 100}
    assert said.index("open_page") < said.index('"record"')
    assert (pc.root / "etc/systemd/system/spice-vdagentd.socket").readlink() == Path("/dev/null")
    pc.ai(as_shipped(True, "1.0.1"), as_shipped(False, "1.0.1"))
    assert (pc.home / SETTINGS).read_text() == CLAUDE and (pc.home / CONFIG).read_text() == CODEX
    pc.run("after-removal")
    assert "apt-mark manual fcitx5-frontend-qt6" in pc.log.read_text()
    pc.run("undo")
    for phase in ("check", "wanted", "settings"):
        assert pc.run(phase) == ""
    with (joined / "migrate.sh").open() as f:       # as apply.sh does it for every user
        assert subprocess.run(["bash", "-s", "user"], stdin=f, capture_output=True, check=True, timeout=60).stdout == b""


def test_fewer_tools_on_1_0_1(tmp_path):
    (tmp_path / "pc").mkdir()
    pc = Computer(tmp_path / "pc", join(tmp_path, "1.0.1") / "migrate.sh")
    text, _ = pc.policy(OLD.replace('"graph_query", ', ""))
    assert values(text)["allow_ai_web"] is False and not {"open_page", "record"} & set(tools_of(text))


def test_from_1_1_0_only_the_last_step(tmp_path):
    assert (join(tmp_path, "1.1.0") / "migrate.sh").read_text() == (MIGRATIONS / "1.2.0/migrate.sh").read_text()


STEP = """set -euo pipefail
kind=%s
case "${1:-}" in
	files) echo etc/$kind.conf ;;
	apply) false_ok=1; [ ! -e '%s/bad-'$kind ]; echo $kind >> '%s/ran'; cat <<'END' >/dev/null
)
END
		;;
	undo) echo undo-$kind >> '%s/ran'; exit 3 ;;
	user) cat >/dev/null; echo user-$kind ;;
	*) ;;
esac
"""


@pytest.fixture
def made_up(tmp_path):
    for version in ("0.9.0", "1.0.0", "1.10.0", "1.9.0", "2.0.0"):
        (tmp_path / "m" / version).mkdir(parents=True)
        (tmp_path / "m" / version / "migrate.sh").write_text(STEP % (version, *[tmp_path] * 3))
    (tmp_path / "m/1.9.0/remove.txt").write_text("# why\nremove aa\nunused bb\nfrees cc\n")
    (tmp_path / "m/1.10.0/remove.txt").write_text("keep aa\nremove cc\n")
    (tmp_path / "m/1.9.0/debs.txt").write_text("x y\n")
    return tmp_path


def test_every_step_runs_in_the_order_of_the_versions(made_up):
    joined = join(made_up, "1.0.0", "1.10.0", made_up / "m")
    assert (joined / "remove.txt").read_text() == "keep aa\nunused bb\nfrees cc\nremove cc\n"
    assert (joined / "debs.txt").read_text() == "x y\n"

    def run(phase):
        ran = made_up / "ran"
        ran.unlink(missing_ok=True)
        r = subprocess.run(["bash", str(joined / "migrate.sh"), phase], capture_output=True, text=True, check=False, timeout=20)
        return r.returncode, ran.read_text().split() if ran.exists() else r.stdout.split()
    assert run("files") == (0, ["etc/1.9.0.conf", "etc/1.10.0.conf"])
    assert run("apply") == (0, ["1.9.0", "1.10.0"])
    assert run("undo") == (1, ["undo-1.10.0", "undo-1.9.0"])        # the second one although the first one failed
    with (joined / "migrate.sh").open() as f:
        r = subprocess.run(["bash", "-s", "user"], stdin=f, capture_output=True, text=True, check=True, timeout=20)
    assert r.stdout.split() == ["user-1.9.0", "user-1.10.0"]
    (made_up / "bad-1.9.0").touch()
    assert run("apply")[0] != 0 and not (made_up / "ran").exists()      # nothing after a step that failed


@pytest.mark.parametrize("bad", [False, True])
def test_apply_sh_with_two_steps(tmp_path, bad):
    """The whole updater: both steps, or neither."""
    s = System(tmp_path / "s")
    source = tmp_path / "m"
    for version, tail in (("1.1.0", ""), ("1.2.0", "false\n" if bad else "")):
        (source / version).mkdir(parents=True)
        f = f"{s.root}/etc/migrated.conf"
        (source / version / "migrate.sh").write_text(
            f'set -euo pipefail\ncase "$1" in\n\tfiles) echo etc/migrated.conf ;;\n\tapply) echo {version} >> \'{f}\'\n{tail}\t\t;;\nesac\n')
    shutil.copy(join(tmp_path, "1.0.1", source=source) / "migrate.sh", s.bundle / "migrate.sh")
    s.seal()
    before = s.state()
    r = s.run()
    if bad:
        assert r.returncode == 1 and s.state() == before, r.stdout
    else:
        assert r.returncode == 0 and (s.root / "etc/migrated.conf").read_text() == "old\n1.1.0\n1.2.0\n", r.stdout


def test_a_bad_request_is_refused(tmp_path):
    for args in ((), (str(MIGRATIONS), "1.2.0", "1.1.0", str(tmp_path)), (str(MIGRATIONS), "x", "1.2.0", str(tmp_path))):
        r = subprocess.run([sys.executable, "-I", str(JOIN), *args], capture_output=True, check=False, timeout=20)
        assert r.returncode != 0 and not os.listdir(tmp_path)
