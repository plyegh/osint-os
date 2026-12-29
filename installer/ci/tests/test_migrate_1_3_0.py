"""installer/update/migrations/1.3.0/migrate.sh, and the ways to 1.3.0 from 1.0.1, 1.1.0 and 1.2.0 (role 9). Offline, no
root: the real scripts with their paths in a temporary directory."""
# ruff: noqa: E501 - lists of paths, command lines
import json
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
from test_migrate_1_1_0 import AS_1_2_0, AS_1_3_0, CHROOT, OLD, PATH_FORM, POLICY, Machine, values
from test_migrate_1_1_0 import NOW as AS_1_1_0
from test_migrate_1_2_0 import CLAUDE, CODEX, CONFIG, MIGRATIONS, REPO, SETTINGS, Computer, as_shipped, join

MIGRATE = MIGRATIONS / "1.3.0/migrate.sh"
UNIT = CHROOT / "usr/lib/systemd/user/osint-gatewayd.service"


def merged(m: Machine, text: str) -> tuple[str, str]:
    """The policy after the update and what was said about it; a second run changes and says nothing."""
    f = m.root / POLICY
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_bytes(text.encode())
    f.chmod(0o640)
    said = m.run("apply")
    once = f.read_bytes()
    assert f.stat().st_mode & 0o777 == 0o640 and [p.name for p in f.parent.iterdir()] == ["policy.toml"]
    assert m.run("apply") == "" and f.read_bytes() == once
    return once.decode(), said


def tools_of(text: str) -> list[str]:
    return values(text)["tools"]


def with_tools(text: str, tools: list[str]) -> str:
    return re.sub(r"(?s)tools = \[.*?\]\n", lambda _: f"tools = {json.dumps(tools)}\n", text)


@pytest.fixture
def pc(tmp_path):
    return Machine(tmp_path, MIGRATE)


# ------------------------------------------------------------------------------ policy.toml
def test_a_changed_policy_of_1_2_0_gets_what_is_new(pc):
    text, said = merged(pc, AS_1_2_0.replace("max_items = 200", "max_items = 100   # mine"))
    assert values(text) == values(AS_1_3_0) | {"max_items": 100} and "max_items = 100   # mine" in text
    assert '"open_page", "look", "record"' in text and "look" in said and "allow_ai_images = true" in said
    assert text.index("allow_ai_web = true") < text.index("allow_ai_images = true") < text.index("max_calls_per_minute")


def test_only_the_policy_is_named_and_changed(pc):
    assert pc.run("files").splitlines() == [POLICY] and PATH_FORM.match(POLICY)
    assert merged(pc, AS_1_3_0) == (AS_1_3_0, "")
    (pc.root / POLICY).unlink()
    assert pc.run("apply") == "" and not (pc.root / POLICY).exists()


def test_without_a_list_the_gateway_has_its_own(pc):
    old = re.sub(r"(?s)tools = \[.*?\]\n", "", AS_1_2_0)
    text, said = merged(pc, old)
    assert values(text) == values(old) | {"allow_ai_images": True} and '"look"' not in said


@pytest.mark.parametrize("gone", [
    (), ("record",), ("open_page",), ("open_page", "record"), ("findings", "changes"), ("findings", "changes", "open_page", "record"),
    ("changes",), ("request_active", "run_approved"), ("detect", "case_create"), ("run_passive", "pivot_passive", "open_page", "record")])
def test_a_list_that_still_reads_gets_it(pc, gone):
    """The lists of older releases, and those without something that has nothing to do with it."""
    old = with_tools(AS_1_2_0, [t for t in tomllib.loads(AS_1_2_0)["gateway"]["tools"] if t not in gone])
    text, said = merged(pc, old)
    assert tools_of(text) == sorted([*tools_of(old), "look"]) and "stays; new in it" in said
    assert values(text) | {"tools": 0} == values(old) | {"tools": 0, "allow_ai_images": True}


@pytest.mark.parametrize("tools", [
    [], ["detect"], [t for t in tools_of(AS_1_2_0) if t != "graph_query"], [t for t in tools_of(AS_1_2_0) if t != "report"],
    [t for t in tools_of(AS_1_2_0) if t != "findings"], ["run_passive", "open_page", "record"]])
def test_a_list_made_shorter_on_purpose_stays_and_it_says_so(pc, tools):
    text, said = merged(pc, with_tools(AS_1_2_0, tools))
    assert values(text) == values(AS_1_2_0) | {"tools": sorted(tools), "allow_ai_images": False}
    assert "was not added" in said and "It is false because" in text


@pytest.mark.parametrize(("old", "new"), [
    ("allow_ai_web = true", "allow_ai_web = false"), ('providers = ["anthropic", "openai", "xai", "ollama"]', 'providers = ["ollama"]'),
    ("max_calls_per_minute = 60", "max_calls_per_minute = 30"),
    ("ai_created_cases_allow_external_llm = true", "ai_created_cases_allow_external_llm = false")])
def test_what_the_administrator_chose_stays(pc, old, new):
    assert AS_1_2_0.count(old) == 1
    mine = AS_1_2_0.replace(old, new)
    text, _ = merged(pc, mine)
    assert values(text) == values(mine) | {"allow_ai_images": True, "tools": tools_of(AS_1_3_0)} and new in text


@pytest.mark.parametrize("line", ["allow_ai_images = false\n", "allow_ai_images = true\n"])
def test_a_choice_about_pictures_that_is_there_already_stays(pc, line):
    mine = AS_1_2_0.replace("max_items = 200\n", f"max_items = 200\n{line}")
    text, said = merged(pc, mine)
    assert text.count("allow_ai_images =") == 1 and line in text and tools_of(text) == tools_of(AS_1_3_0)
    assert "allow_ai_images" not in said


@pytest.mark.parametrize("change", [
    lambda t: t.replace("\n", "\r\n"), lambda t: t.replace('"', "'"),
    lambda t: t.replace("[gateway]\n", ""), lambda t: t + '\n[other]\ntools = ["open_page"]\nallow_ai_web = true\n',
    lambda t: t.replace("# Tools exposed", '# not "open_page" or "pivot_passive": tools = [ exposed'),
    lambda t: t.replace('run_approved"]', 'run_approved",\n]')])
def test_other_ways_to_write_it(pc, change):
    text, said = merged(pc, change(AS_1_2_0))
    got = values(text)
    assert got["tools"] == tools_of(AS_1_3_0) and got["allow_ai_images"] is True and "please" not in said
    assert text.count("\r\n") in (0, text.count("\n"))
    assert tomllib.loads(text).get("other") in (None, {"tools": ["open_page"], "allow_ai_web": True})


@pytest.mark.parametrize("text", ["[gateway\n", "gateway = 1\n", 'tools = "all"\n', "tools = [1]\n", 'gateway = { level_max = "passive" }\n'])
def test_what_cannot_be_changed_is_said_and_left(pc, text):
    (pc.root / POLICY).parent.mkdir(parents=True)
    (pc.root / POLICY).write_text(text)
    assert pc.run("apply").startswith("note: ") and (pc.root / POLICY).read_text() == text


def test_a_link_is_not_replaced(pc):
    (pc.root / "etc/osint-os").mkdir()
    (pc.root / "mine.toml").write_text(AS_1_2_0)
    (pc.root / POLICY).symlink_to(pc.root / "mine.toml")
    assert "not a plain file" in pc.run("apply")
    assert (pc.root / POLICY).is_symlink() and (pc.root / "mine.toml").read_text() == AS_1_2_0


# ------------------------------------------------------------------------------ package and service
def test_the_package_for_pictures_stays(pc):
    """An image has it as a dependency; without this line "osint update" could take it away one day."""
    pc.run("after-removal")
    assert pc.log.read_text() == "apt-mark manual python3-gi-cairo\n"
    listed = (REPO / "os/kali-config/variant-osint/package-lists/osint.list.chroot").read_text().splitlines()
    assert "python3-gi-cairo" in listed


def test_the_changed_service_counts_from_the_restart():
    """A unit of the user's session: the bundle brings the file, apply.sh reloads systemd and asks for a restart."""
    assert re.search(r"(?m)^MemoryMax=60%$", UNIT.read_text())
    apply = (REPO / "installer/update/apply.sh").read_text()
    assert "\nsystemctl daemon-reload\n" in apply and apply.rstrip().endswith("\nrestart")
    assert "services and menus of $new start with the next boot" in apply


# ------------------------------------------------------------------------------ several releases in one update
@pytest.mark.parametrize(("start", "policy"), [("1.0.1", OLD), ("1.1.0", AS_1_1_0)])
def test_from_an_older_release_in_one_update(tmp_path, start, policy):
    joined = join(tmp_path, start, "1.3.0")
    assert sorted(p.name for p in joined.iterdir()) == ["migrate.sh", "remove.txt"] and (joined / "remove.txt").read_text() == ""
    (tmp_path / "pc").mkdir()
    pc = Computer(tmp_path / "pc", joined / "migrate.sh")
    named = pc.run("files").splitlines()
    assert named.count(POLICY) == (3 if start == "1.0.1" else 2) and all(PATH_FORM.match(f) for f in named)
    text, said = pc.policy(policy.replace("max_items = 200", "max_items = 100"))
    assert values(text) == values(AS_1_3_0) | {"max_items": 100}
    assert said.index('"record"') < said.index('"look"') and "please" not in said
    assert text.index("allow_ai_web = true") < text.index("allow_ai_images = true")
    assert pc.policy(text) == (text, "")
    if start == "1.0.1":
        assert (pc.root / "etc/systemd/system/spice-vdagentd.socket").readlink() == Path("/dev/null")
    pc.ai(as_shipped(True, start), as_shipped(False, start))
    assert (pc.home / SETTINGS).read_text() == CLAUDE and (pc.home / CONFIG).read_text() == CODEX
    pc.run("after-removal")
    log = pc.log.read_text()
    assert "apt-mark manual python3-gi-cairo" in log and ("apt-mark manual fcitx5-frontend-qt6" in log) == (start == "1.0.1")
    pc.run("undo")
    for phase in ("check", "wanted", "settings"):
        assert pc.run(phase) == ""
    with (joined / "migrate.sh").open() as f:       # as apply.sh does it for every user
        assert subprocess.run(["bash", "-s", "user"], stdin=f, capture_output=True, check=True, timeout=60).stdout == b""


def test_fewer_tools_on_1_0_1_mean_nothing_new(tmp_path):
    (tmp_path / "pc").mkdir()
    pc = Computer(tmp_path / "pc", join(tmp_path, "1.0.1", "1.3.0") / "migrate.sh")
    text, said = pc.policy(OLD.replace('"graph_query", ', ""))
    got = values(text)
    assert got["allow_ai_web"] is False and got["allow_ai_images"] is False
    assert not {"open_page", "record", "look"} & set(got["tools"]) and said.count("was not added") == 2


def test_from_1_2_0_only_the_last_step(tmp_path):
    assert (join(tmp_path, "1.2.0", "1.3.0") / "migrate.sh").read_text() == MIGRATE.read_text()
