"""installer/update/migrations/2.0.0/migrate.sh does nothing, and the ways to 2.0.0, above all the one from 1.0.1, the
release that users have (role 9). Offline, no root: the real scripts with their paths in a temporary directory."""
# ruff: noqa: E501 - lists of paths, command lines
import re
import subprocess

import pytest
from test_migrate_1_1_0 import (
    AS_1_2_0,
    AS_1_3_0,
    AS_1_5_0,
    MASKS,
    OLD,
    PATH_FORM,
    POLICY,
    START,
    TODAY,
    Machine,
    values,
)
from test_migrate_1_1_0 import NOW as AS_1_1_0
from test_migrate_1_2_0 import CLAUDE, CODEX, CONFIG, MIGRATIONS, SETTINGS, Computer, as_shipped, join
from update_harness import System

MIGRATE = MIGRATIONS / "2.0.0/migrate.sh"
PHASES = ("check", "files", "wanted", "settings", "apply", "undo", "before-removal", "after-removal", "user")
STEPS = ["step_1_1_0", "step_1_2_0", "step_1_3_0", "step_1_4_0", "step_1_5_0", "step_1_6_0", "step_1_7_0", "step_2_0_0"]


def test_nothing_happens(tmp_path):
    pc = Machine(tmp_path, MIGRATE)
    (pc.root / POLICY).parent.mkdir(parents=True, exist_ok=True)
    (pc.root / POLICY).write_text(TODAY)
    for phase in PHASES:
        assert pc.run(phase) == ""
    assert (pc.root / POLICY).read_text() == TODAY and not pc.log.exists()
    assert subprocess.run(["bash", str(MIGRATE), "other"], capture_output=True, timeout=60).returncode == 2


def test_from_1_7_0_only_the_last_step(tmp_path):
    joined = join(tmp_path, "1.7.0", "2.0.0")
    assert sorted(p.name for p in joined.iterdir()) == ["migrate.sh", "remove.txt"]
    assert (joined / "migrate.sh").read_text() == MIGRATE.read_text() and (joined / "remove.txt").read_text() == ""


@pytest.mark.parametrize(("start", "policy", "named"), [
    ("1.0.1", OLD, 5), ("1.1.0", AS_1_1_0, 4), ("1.2.0", AS_1_2_0, 3), ("1.3.0", AS_1_3_0, 2), ("1.4.0", AS_1_5_0, 1),
    ("1.5.0", AS_1_5_0, 1), ("1.6.0", TODAY, 0)])
def test_from_an_older_release_in_one_update(tmp_path, start, policy, named):
    joined = join(tmp_path, start, "2.0.0")
    assert sorted(p.name for p in joined.iterdir()) == ["migrate.sh", "remove.txt"] and (joined / "remove.txt").read_text() == ""
    # every release after the start, in the order of the versions
    script = (joined / "migrate.sh").read_text()
    assert re.findall(r"(?m)^(step_\w+)\(\)", script) == [s for s in STEPS if s > "step_" + start.replace(".", "_")]
    (tmp_path / "pc").mkdir()
    # only a bundle from before 1.2.0 has the step for the settings of the AI programs
    pc = (Computer if start in ("1.0.1", "1.1.0") else Machine)(tmp_path / "pc", joined / "migrate.sh")
    files = pc.run("files").splitlines()
    assert files.count(POLICY) == named and all(PATH_FORM.match(f) for f in files)
    text, said = Computer.policy(pc, policy.replace("max_items = 200", "max_items = 100"))
    assert values(text) == values(TODAY) | {"max_items": 100}
    assert ('"write_summary"' in said) == (named > 0) and "please" not in said and "was not added" not in said
    assert Computer.policy(pc, text) == (text, "")
    if start in ("1.0.1", "1.1.0"):
        pc.ai(as_shipped(True, start), as_shipped(False, start))
        assert (pc.home / SETTINGS).read_text() == CLAUDE and (pc.home / CONFIG).read_text() == CODEX
    pc.run("after-removal")
    log = pc.log.read_text() if pc.log.exists() else ""
    # python3-gi-cairo came with 1.3.0, fcitx5-frontend-qt6 with 1.1.0
    assert ("apt-mark manual python3-gi-cairo" in log) == (start in ("1.0.1", "1.1.0", "1.2.0"))
    assert ("apt-mark manual fcitx5-frontend-qt6" in log) == (start == "1.0.1")
    pc.run("undo")
    for phase in ("check", "wanted", "settings"):
        assert pc.run(phase) == ""
    with (joined / "migrate.sh").open() as f:       # as apply.sh does it for every user
        assert subprocess.run(["bash", "-s", "user"], stdin=f, capture_output=True, check=True, timeout=60).stdout == b""


@pytest.mark.parametrize("tools", [("findings", "changes"), ("record", "open_page")])
def test_a_policy_with_the_tools_of_older_releases_ends_complete(tmp_path, tools):
    """1.0.1 left a policy.toml that somebody had changed before as it was: it can have an even older list."""
    (tmp_path / "pc").mkdir()
    pc = Computer(tmp_path / "pc", join(tmp_path, "1.0.1", "2.0.0") / "migrate.sh")
    old = OLD.replace("max_items = 200", "max_items = 100")
    for name in tools:
        old = old.replace(f'"{name}", ', "")
    text, said = pc.policy(old)
    got, want = values(text), values(TODAY)
    assert set(want["tools"]) - set(got["tools"]) <= {"findings", "changes"} and got["allow_ai_web"] is True, said


@pytest.mark.parametrize("bad", [False, True])
def test_the_whole_updater_from_1_0_1(tmp_path, bad):
    """apply.sh with the real joined steps, on a system where spice-vdagent was installed by hand and the policy was
    changed. With an error at the very end everything is as before."""
    base = tmp_path / "s"
    base.mkdir()
    pc = Computer(base, join(tmp_path, "1.0.1", "2.0.0") / "migrate.sh")      # its root is the one of System
    pc.run("check")             # writes its stand-ins for systemctl and others
    s = System(base)
    mine = OLD.replace("max_items = 200", "max_items = 100   # mine")
    (s.root / POLICY).write_text(mine)
    for f in START:
        (s.root / f).parent.mkdir(parents=True, exist_ok=True)
        (s.root / f).write_text("x")
    for name, text in ((SETTINGS, as_shipped(True, "1.0.1")), (CONFIG, as_shipped(False, "1.0.1"))):
        (pc.home / name).parent.mkdir(parents=True, exist_ok=True)
        (pc.home / name).write_text(text)
    text = pc.script.read_text()
    assert text.count('\nmain "$@"; exit\n') == 1
    text = text.replace('\nmain "$@"; exit\n', f'\nexport PATH={pc.bin}:/usr/bin:/bin\nmain "$@"\n'
                        + ('[ "$1" != apply ] || exit 1\n' if bad else ""))
    (s.bundle / "migrate.sh").write_text(text)
    s.seal()
    before = s.state()
    r = s.run()
    if bad:
        assert r.returncode == 1 and "1.0.1 is back" in r.stdout and s.app() == "1.0.1", r.stdout
        assert s.state() == before
        return
    assert (r.returncode, s.app(), s.recoverable) == (0, "2.0.0", False), r.stdout
    now = (s.root / POLICY).read_text()
    assert "max_items = 100   # mine" in now and values(now) == values(TODAY) | {"max_items": 100}
    assert {str((s.root / f).readlink()) for f in MASKS} == {"/dev/null"}
    assert not [f for f in START if (s.root / f).exists()]
    assert (pc.home / SETTINGS).read_text() == CLAUDE and (pc.home / CONFIG).read_text() == CODEX
    # a bundle that was already installed can run again
    r = s.run()
    assert r.returncode == 0 and (s.root / POLICY).read_text() == now, r.stdout
