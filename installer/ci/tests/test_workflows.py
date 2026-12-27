"""The GitHub workflows and their scripts, with a made-up "gh" and small repositories (role 9). Offline."""

import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[3]
FLOWS = {f.stem: yaml.safe_load(f.read_text()) for f in (REPO / ".github/workflows").glob("*.yml")}
SHA = "a" * 40
# answers from files; applies --jq like the real one
GH = r"""#!/bin/bash
echo "$*" >> "$H/log"
if [ "$1" = api ]; then
	f="$H/$(sed 's/?.*//; s|/|_|g' <<<"$2")"
	[ -e "$f" ] || { echo "gh: HTTP 500" >&2; exit 1; }
	exec jq -r "$4" "$f"
fi
[ "$1 $2" = "release download" ] || [ "$1 $2" = "run download" ] || exit 2
while [ "$1" != --dir ]; do shift; done
if [ "${2##*/}" = parts ]; then set -- --dir "$2/sbom-amd64"; fi
mkdir -p "$2"
[ -e "$H/nothing" ] || echo '{}' > "$2/x-amd64.spdx.json"
"""


class Hub:
    def __init__(self, base: Path):
        self.home = base
        (base / "bin").mkdir()
        (base / "bin/gh").write_text(GH)
        (base / "bin/gh").chmod(0o755)

    def answer(self, path: str, data: object) -> None:
        (self.home / f"repos/o/r/{path}".replace("/", "_")).write_text(json.dumps(data))

    def run(self, script: str, *args: object) -> subprocess.CompletedProcess:
        env = {
            "PATH": f"{self.home}/bin:{os.environ['PATH']}",
            "H": str(self.home),
            "REPO": "o/r",
            "PAUSE": "0",
        }
        return subprocess.run(
            ["bash", str(REPO / "installer/ci" / script), *map(str, args)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )


@pytest.fixture
def hub(tmp_path) -> Hub:
    return Hub(tmp_path)


def build(number: int, event: str = "push", fork: bool = False) -> dict:
    return {
        "id": number,
        "event": event,
        "repository": {"full_name": "o/r"},
        "head_repository": {"full_name": "x/r" if fork else "o/r"},
    }


def test_sbom_of_the_published_release(hub, tmp_path):
    hub.answer(
        "releases",
        [
            {"tag_name": "datapack-20270101", "draft": False, "prerelease": False},
            {"tag_name": "v2.0.0", "draft": True, "prerelease": False},
            {"tag_name": "v1.0.0", "draft": False, "prerelease": False},
        ],
    )
    r = hub.run("latest-sbom.sh", tmp_path / "out")
    assert (r.returncode, r.stdout) == (0, "release v1.0.0\n") and list(
        (tmp_path / "out").glob("*.spdx.json")
    )


def test_sbom_of_the_last_build_while_nothing_is_published(hub, tmp_path):
    hub.answer("releases", [{"tag_name": "v1.0.0", "draft": True, "prerelease": False}])
    hub.answer(
        "actions/workflows/build-iso.yml/runs",
        {
            "workflow_runs": [
                build(9, "pull_request"),
                build(8, fork=True),
                build(10),
                build(7),
                build(6, "workflow_dispatch"),
            ]
        },
    )
    hub.answer("actions/runs/7/artifacts", {"artifacts": [{"name": "sbom-amd64", "expired": True}]})
    # the newest build is of one architecture only
    hub.answer("actions/runs/10/artifacts", {"artifacts": [{"name": "sbom-amd64", "expired": False}]})
    hub.answer(
        "actions/runs/6/artifacts",
        {"artifacts": [{"name": n, "expired": False} for n in ("build-log", "sbom-amd64", "sbom-arm64")]},
    )
    r = hub.run("latest-sbom.sh", tmp_path / "out")
    assert r.returncode == 0 and r.stdout.startswith("build-iso run 6 "), r.stderr
    assert [f.name for f in (tmp_path / "out").iterdir()] == ["x-amd64.spdx.json"]


def test_no_release_is_not_an_error_and_an_error_is_not_no_release(hub, tmp_path):
    r = hub.run("latest-sbom.sh", tmp_path / "a")
    assert r.returncode != 0 and not r.stdout  # GitHub answers with an error
    hub.answer("releases", [])
    assert hub.run("latest-sbom.sh", tmp_path / "b").returncode != 0
    hub.answer("actions/workflows/build-iso.yml/runs", {"workflow_runs": []})
    r = hub.run("latest-sbom.sh", tmp_path / "c")
    assert (r.returncode, r.stdout) == (0, "")  # neither a release nor a build
    hub.answer("releases", [{"tag_name": "v1.0.0", "draft": False, "prerelease": False}])
    (hub.home / "nothing").write_text("")
    assert hub.run("latest-sbom.sh", tmp_path / "d").returncode != 0


def ci(*runs: tuple[int, str, str, str | None]) -> dict:
    return {
        "workflow_runs": [{"run_number": n, "event": e, "status": s, "conclusion": c} for n, e, s, c in runs]
    }


@pytest.mark.parametrize(
    ("runs", "fine"),
    [
        ([(1, "push", "completed", "success")], True),
        ([(1, "push", "completed", "success"), (2, "workflow_dispatch", "completed", "failure")], False),
        ([(1, "push", "completed", "cancelled")], False),
        ([(1, "pull_request", "completed", "success")], False),
        ([(1, "push", "in_progress", None)], False),
        ([], False),
    ],
)
def test_a_release_waits_for_a_green_ci(hub, runs, fine):
    hub.answer("actions/workflows/ci.yml/runs", ci(*runs))
    r = hub.run("ci-green.sh", SHA)
    assert (r.returncode == 0) is fine, r.stdout
    assert f"head_sha={SHA}" in (hub.home / "log").read_text()


def test_a_release_stops_when_github_does_not_answer(hub):
    assert hub.run("ci-green.sh", SHA).returncode != 0


@pytest.fixture
def history(tmp_path):
    """0.9.0 without a tag, 1.0.0 with one, then the version that is asked."""
    env = (
        os.environ
        | {
            f"GIT_{who}_{what}": "x@example.com"
            for who in ("AUTHOR", "COMMITTER")
            for what in ("NAME", "EMAIL")
        }
        | {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    )

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(tmp_path), *args], env=env, capture_output=True, text=True, check=True
        ).stdout.strip()

    def commit(version: str) -> str:
        (tmp_path / "VERSION").write_text(version + "\n")
        git("add", "-A")
        git("commit", "-q", "-m", version)
        return git("rev-parse", "HEAD")

    def ask() -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", str(REPO / "installer/ci/previous-release.sh")],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    git("init", "-q")
    return git, commit, ask, tmp_path


def test_the_commit_that_the_bundle_starts_from(history):
    git, commit, ask, path = history
    commit("0.3.0")
    git("tag", "v0.3.0")
    old = commit("0.9.0")
    name = path / "installer/update/migrations/1.0.0/from"
    name.parent.mkdir(parents=True)
    name.write_text(old + "\n")
    new = commit("1.0.0")
    assert ask().stdout.strip() == old  # not the tag of 0.3.0
    git("tag", "v1.0.0")
    assert ask().stdout.strip() == old
    commit("1.0.1")
    assert ask().stdout.strip() == new  # the newest tag below this version
    git("tag", "v0.9.0", "v0.3.0")
    commit("1.0.0")
    r = ask()
    assert r.returncode == 1 and "the tag v0.9.0 is" in r.stderr


def test_a_first_release_has_nothing_to_start_from(history):
    _, commit, ask, _ = history
    commit("0.1.0")
    assert ask().returncode == 1


# -------------------------------------------------- the workflows themselves
def steps(flow: str, job: str) -> list[dict]:
    return FLOWS[flow]["jobs"][job]["steps"]


def test_actions_are_pinned_and_rights_are_few():
    for name, flow in FLOWS.items():
        assert flow["permissions"] == {}, name
        for job in flow["jobs"].values():
            assert "permissions" in job, name
            for step in job["steps"]:
                assert "uses" not in step or re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", step["uses"]), step


def test_nothing_is_published_before_ci_the_images_and_the_bundle_are_done():
    jobs = FLOWS["build-iso"]["jobs"]
    assert jobs["build"]["needs"] == jobs["update"]["needs"] == "ci-green"
    assert jobs["release"]["needs"] == ["build", "update", "attest"] and jobs["attest"]["needs"] == [
        "build",
        "update",
    ]
    for need in ("build", "update"):
        assert f"needs.{need}.result == 'success'" in jobs["release"]["if"]
    writers = [name for name, job in jobs.items() if job["permissions"].get("contents") == "write"]
    assert writers == ["release"]


def test_a_data_pack_without_a_key_ends_green():
    first, *later = steps("datapack", "release")
    assert first["id"] == "key" and "::notice::" in first["run"] and "exit 1" not in first["run"]
    for step in later:
        assert "steps.key.outputs.present == 'true'" in step["if"] or step["name"].startswith(
            "Remove the signing key"
        )


def test_the_daily_scan_reports_what_it_could_not_check():
    result = next(s for s in steps("scan-daily", "scan") if s.get("id") == "result")["run"]
    for name in ("LOCKS", "NPM", "SBOM"):
        assert f'[ "${name}" != success ]' in result


def test_an_exception_that_waits_for_approval_is_not_active():
    """docs/security/exceptions.md: only a human approves. A prepared line is a comment."""
    lines = (REPO / "installer/ci/kev-false-positives.txt").read_text().splitlines()
    active = [x for x in lines if x and not x.startswith("#")]
    assert active and all(re.search(r"Approved by \S+ \d{4}-\d\d-\d\d", x) for x in active)
