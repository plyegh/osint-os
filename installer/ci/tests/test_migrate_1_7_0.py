"""installer/update/migrations/1.7.0/migrate.sh does nothing, and the ways to 1.7.0 from 1.0.1 and every release since
(role 9). Offline, no root: the real scripts with their paths in a temporary directory."""
# ruff: noqa: E501 - lists of paths, command lines
import subprocess
from pathlib import Path

import pytest
from test_migrate_1_1_0 import AS_1_2_0, AS_1_3_0, AS_1_5_0, OLD, PATH_FORM, POLICY, TODAY, Machine, values
from test_migrate_1_1_0 import NOW as AS_1_1_0
from test_migrate_1_2_0 import CLAUDE, CODEX, CONFIG, MIGRATIONS, SETTINGS, Computer, as_shipped, join

MIGRATE = MIGRATIONS / "1.7.0/migrate.sh"
PHASES = ("check", "files", "wanted", "settings", "apply", "undo", "before-removal", "after-removal", "user")


@pytest.mark.parametrize("policy", [TODAY, AS_1_5_0])
def test_nothing_happens(tmp_path, policy):
    pc = Machine(tmp_path, MIGRATE)
    (pc.root / POLICY).parent.mkdir(parents=True, exist_ok=True)
    (pc.root / POLICY).write_text(policy)
    for phase in PHASES:
        assert pc.run(phase) == ""
    assert (pc.root / POLICY).read_text() == policy and not pc.log.exists()
    assert subprocess.run(["bash", str(MIGRATE), "other"], capture_output=True, timeout=60).returncode == 2


def test_from_1_6_0_only_the_last_step(tmp_path):
    joined = join(tmp_path, "1.6.0", "1.7.0")
    assert sorted(p.name for p in joined.iterdir()) == ["migrate.sh", "remove.txt"]
    assert (joined / "migrate.sh").read_text() == MIGRATE.read_text() and (joined / "remove.txt").read_text() == ""


@pytest.mark.parametrize(("start", "policy", "named"), [
    ("1.0.1", OLD, 5), ("1.1.0", AS_1_1_0, 4), ("1.2.0", AS_1_2_0, 3), ("1.3.0", AS_1_3_0, 2), ("1.4.0", AS_1_5_0, 1),
    ("1.5.0", AS_1_5_0, 1)])
def test_from_an_older_release_in_one_update(tmp_path, start, policy, named):
    joined = join(tmp_path, start, "1.7.0")
    assert sorted(p.name for p in joined.iterdir()) == ["migrate.sh", "remove.txt"] and (joined / "remove.txt").read_text() == ""
    script = (joined / "migrate.sh").read_text()
    assert "step_1_6_0" in script and "step_1_7_0" in script
    (tmp_path / "pc").mkdir()
    # only a bundle from before 1.2.0 has the step for the settings of the AI programs
    pc = (Computer if start in ("1.0.1", "1.1.0") else Machine)(tmp_path / "pc", joined / "migrate.sh")
    files = pc.run("files").splitlines()
    assert files.count(POLICY) == named and all(PATH_FORM.match(f) for f in files)
    text, said = Computer.policy(pc, policy.replace("max_items = 200", "max_items = 100"))
    assert values(text) == values(TODAY) | {"max_items": 100}
    assert '"write_summary"' in said and "please" not in said and "was not added" not in said
    assert Computer.policy(pc, text) == (text, "")
    if start == "1.0.1":
        assert (pc.root / "etc/systemd/system/spice-vdagentd.socket").readlink() == Path("/dev/null")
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
