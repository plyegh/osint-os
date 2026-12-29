"""installer/update/migrations/1.4.0/migrate.sh, and the ways to 1.4.0 from 1.0.1 and every release since (role 9).
Offline, no root: the real scripts with their paths in a temporary directory."""
# ruff: noqa: E501 - lists of paths, command lines
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
from test_migrate_1_1_0 import AS_1_2_0, AS_1_3_0, AS_1_5_0, OLD, PATH_FORM, POLICY, Machine, values
from test_migrate_1_1_0 import NOW as AS_1_1_0
from test_migrate_1_2_0 import CLAUDE, CODEX, CONFIG, MIGRATIONS, SETTINGS, Computer, as_shipped, join
from test_migrate_1_3_0 import merged, tools_of, with_tools

MIGRATE = MIGRATIONS / "1.4.0/migrate.sh"
BEFORE = tools_of(AS_1_3_0)


@pytest.fixture
def pc(tmp_path):
    return Machine(tmp_path, MIGRATE)


# ------------------------------------------------------------------------------ policy.toml
def test_the_policies_differ_in_this_tool_only():
    assert values(AS_1_5_0) == values(AS_1_3_0) | {"tools": sorted([*BEFORE, "leads"])} and "leads" not in AS_1_3_0


def test_a_changed_policy_of_1_3_0_gets_what_is_new(pc):
    text, said = merged(pc, AS_1_3_0.replace("max_items = 200", "max_items = 100   # mine"))
    assert text == AS_1_5_0.replace("max_items = 200", "max_items = 100   # mine")
    assert said.count("\n") == 1 and 'stays; new in it: the tool "leads"' in said


def test_only_the_policy_is_named_and_changed(pc):
    assert pc.run("files").splitlines() == [POLICY] and PATH_FORM.match(POLICY)
    assert merged(pc, AS_1_5_0) == (AS_1_5_0, "")
    (pc.root / POLICY).unlink()
    assert pc.run("apply") == "" and not (pc.root / POLICY).exists()
    for phase in ("check", "wanted", "settings", "undo", "before-removal", "after-removal", "user"):
        assert pc.run(phase) == ""
    assert not pc.log.exists()


def test_without_a_list_the_gateway_has_its_own(pc):
    old = re.sub(r"(?s)tools = \[.*?\]\n", "", AS_1_3_0)
    assert merged(pc, old) == (old, "")


@pytest.mark.parametrize("gone", [
    (), ("look",), ("record",), ("open_page",), ("open_page", "look", "record"), ("findings", "changes"),
    ("findings", "changes", "open_page", "look", "record"), ("changes",), ("request_active", "run_approved"),
    ("detect", "case_create"), ("run_passive", "pivot_passive", "open_page", "look", "record")])
def test_a_list_that_still_reads_gets_it(pc, gone):
    """The lists of older releases, and those without something that has nothing to do with it."""
    old = with_tools(AS_1_3_0, [t for t in tomllib.loads(AS_1_3_0)["gateway"]["tools"] if t not in gone])
    text, said = merged(pc, old)
    assert tools_of(text) == sorted([*tools_of(old), "leads"]) and "stays; new in it" in said
    assert values(text) | {"tools": 0} == values(old) | {"tools": 0}


@pytest.mark.parametrize("tools", [
    [], ["detect"], [t for t in BEFORE if t != "graph_query"], [t for t in BEFORE if t != "report"],
    [t for t in BEFORE if t != "findings"], ["run_passive", "open_page", "look", "record"]])
def test_a_list_made_shorter_on_purpose_stays_and_it_says_so(pc, tools):
    old = with_tools(AS_1_3_0, tools)
    text, said = Computer.policy(pc, old)
    assert text == old and "was not added" in said and said.count("\n") == 1


@pytest.mark.parametrize("change", [
    lambda t: t.replace("\n", "\r\n"), lambda t: t.replace('"', "'"),
    lambda t: t.replace("[gateway]\n", ""), lambda t: t + '\n[other]\ntools = ["graph_query"]\n',
    lambda t: t.replace("# Tools exposed", '# not "graph_query" or "entity_get": tools = [ exposed'),
    lambda t: t.replace('"graph_query", ', "").replace('run_approved"]', 'run_approved",\n  "graph_query",\n]')])
def test_other_ways_to_write_it(pc, change):
    old = change(AS_1_3_0)
    text, said = merged(pc, old)
    assert values(text) == values(AS_1_5_0) and "please" not in said
    assert text.count("\r\n") in (0, text.count("\n")) and len(text) == len(old) + len(', "leads"')
    assert tomllib.loads(text).get("other") in (None, {"tools": ["graph_query"]})


@pytest.mark.parametrize("text", ["[gateway\n", "gateway = 1\n", 'tools = "all"\n', "tools = [1]\n",
                                  with_tools(AS_1_3_0, []).replace("tools = []", 'tools = ["graph\\u005fquery", ' + ", ".join(
                                      f'"{t[:-1]}\\u{ord(t[-1]):04x}"' for t in BEFORE if t != "graph_query") + "]")])
def test_what_cannot_be_changed_is_said_and_left(pc, text):
    after, said = Computer.policy(pc, text)
    assert after == text and said.startswith("note: ") and said.count("\n") == 1


def test_a_link_is_not_replaced(pc):
    (pc.root / "etc/osint-os").mkdir()
    (pc.root / "mine.toml").write_text(AS_1_3_0)
    (pc.root / POLICY).symlink_to(pc.root / "mine.toml")
    assert "not a plain file" in pc.run("apply")
    assert (pc.root / POLICY).is_symlink() and (pc.root / "mine.toml").read_text() == AS_1_3_0


# ------------------------------------------------------------------------------ several releases in one update
@pytest.mark.parametrize(("start", "policy"), [("1.0.1", OLD), ("1.1.0", AS_1_1_0), ("1.2.0", AS_1_2_0)])
def test_from_an_older_release_in_one_update(tmp_path, start, policy):
    joined = join(tmp_path, start, "1.4.0")
    assert sorted(p.name for p in joined.iterdir()) == ["migrate.sh", "remove.txt"] and (joined / "remove.txt").read_text() == ""
    (tmp_path / "pc").mkdir()
    # only a bundle from before 1.2.0 has the step for the settings of the AI programs
    pc = (Machine if start == "1.2.0" else Computer)(tmp_path / "pc", joined / "migrate.sh")
    named = pc.run("files").splitlines()
    assert named.count(POLICY) == {"1.0.1": 4, "1.1.0": 3, "1.2.0": 2}[start] and all(PATH_FORM.match(f) for f in named)
    text, said = Computer.policy(pc, policy.replace("max_items = 200", "max_items = 100"))
    assert values(text) == values(AS_1_5_0) | {"max_items": 100}
    assert said.index('"look"') < said.index('"leads"') and "please" not in said and "was not added" not in said
    assert Computer.policy(pc, text) == (text, "")
    if start == "1.0.1":
        assert (pc.root / "etc/systemd/system/spice-vdagentd.socket").readlink() == Path("/dev/null")
    if start != "1.2.0":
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
    pc = Computer(tmp_path / "pc", join(tmp_path, "1.0.1", "1.4.0") / "migrate.sh")
    text, said = pc.policy(OLD.replace('"graph_query", ', ""))
    got = values(text)
    assert got["allow_ai_web"] is False and got["allow_ai_images"] is False
    assert not {"open_page", "record", "look", "leads"} & set(got["tools"]) and said.count("was not added") == 3


def test_from_1_3_0_only_the_last_step(tmp_path):
    assert (join(tmp_path, "1.3.0", "1.4.0") / "migrate.sh").read_text() == MIGRATE.read_text()
