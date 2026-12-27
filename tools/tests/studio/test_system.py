"""Security status: self-test states (contract C6), root results, no result is ever cut off."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from osint_os.studio import system


def res(state: str, id_: str = "a.b", **kw) -> dict:
    return {"state": state, "id": id_, "message": kw.get("message", "")}


@pytest.fixture
def selftest(tmp_path, monkeypatch):
    def install(results: list[dict]) -> None:
        exe = tmp_path / "run-all"
        out = tmp_path / "out.json"
        out.write_text(json.dumps({"results": results}))
        exe.write_text(f"#!/bin/sh\ncat {out}\n")
        exe.chmod(0o755)
        monkeypatch.setattr(system, "SELFTEST", exe)
        monkeypatch.setattr(system, "ROOT_RESULTS", tmp_path / "none.json")
    return install


def test_skip_and_info_are_neutral(selftest) -> None:
    selftest([{"status": "PASS", "id": "a", "detail": "x"}, res("SKIP", "b"), res("INFO", "c")])
    d = system.doctor()
    assert d["overall"] == "ok"
    assert [c["state"] for c in d["checks"]] == ["ok", "skip", "info"]
    selftest([res("SKIP"), res("INFO")])
    assert system.doctor()["overall"] == "unknown"       # nothing was checked: not "ok"
    selftest([res("PASS"), res("WARN", "b"), res("INFO", "c")])
    assert system.doctor()["overall"] == "attention"


def test_fail_after_200_results_counts(selftest) -> None:
    selftest([res("PASS", f"c.{i}") for i in range(250)] + [res("FAIL", "last", message="broken")])
    d = system.doctor()
    assert d["overall"] == "problem" and d["checks"][-1]["id"] == "last" and len(d["checks"]) == 251


def test_too_many_results_are_announced(selftest, monkeypatch) -> None:
    monkeypatch.setattr(system, "MAX_CHECKS", 3)
    selftest([res("PASS", f"c.{i}") for i in range(5)])
    assert system.doctor()["overall"] == "attention"


@pytest.mark.parametrize("doc", ["[]", "{}", '{"results": [1]}', "nonsense"])
def test_unreadable_output_is_unknown(selftest, tmp_path, doc) -> None:
    selftest([])
    (tmp_path / "out.json").write_text(doc)
    assert system.doctor()["overall"] == "unknown"


def test_slow_selftest_falls_back_to_the_root_results(selftest, monkeypatch) -> None:
    selftest([])
    monkeypatch.setattr(system, "_run", lambda argv, timeout, **env: (-1, b"TimeoutExpired"))
    monkeypatch.setattr(system, "root_results", lambda path=None: None)
    d = system.doctor()
    assert d["overall"] == "unknown" and d["checks"][0]["id"] == "selftest.timeout"
    monkeypatch.setattr(system, "root_results",
                        lambda path=None: (1.0, [{"id": "a", "state": "ok", "detail": ""}]))
    d = system.doctor()
    assert d["overall"] == "ok" and [c["id"] for c in d["checks"]] == ["a"]


def test_merge_root_results() -> None:
    own = [{"id": "a", "state": "skip", "detail": ""}, {"id": "b", "state": "ok", "detail": "now"},
           {"id": "z", "state": "skip", "detail": ""}]
    root = [{"id": "a", "state": "ok", "detail": "1"},
            {"id": "a", "state": "problem", "detail": "2"},
            {"id": "b", "state": "problem", "detail": "at boot"},
            {"id": "c", "state": "attention", "detail": ""}]
    got = {c["id"]: c["state"] for c in system.merge_checks(own, root)}
    assert got == {"a": "problem", "b": "ok", "c": "attention", "z": "skip"}


@pytest.mark.skipif(os.getuid() != 0, reason="needs a root-owned file")
def test_root_results_only_from_a_root_owned_file(tmp_path: Path) -> None:
    p = tmp_path / "selftest.json"
    p.write_text(json.dumps({"ts": 5.0, "results": [res("FAIL", "x", message="m")]}))
    p.chmod(0o644)
    assert system.root_results(p) == (5.0, [{"id": "x", "state": "problem", "detail": "m"}])
    # the document of /usr/lib/osint-os/selftest/run-all --report
    p.write_text(json.dumps({"version": 1, "status": "FAIL", "checked_at": "1970-01-01T00:00:07Z",
                             "results": [{"status": "INFO", "id": "y", "detail": "d"}]}))
    assert system.root_results(p) == (7.0, [{"id": "y", "state": "info", "detail": "d"}])
    p.chmod(0o666)
    assert system.root_results(p) is None
    p.chmod(0o644)
    os.chown(p, 1000, 1000)
    assert system.root_results(p) is None
    os.chown(p, 0, 0)
    link = tmp_path / "link"
    link.symlink_to(p)
    assert system.root_results(link) is None and system.root_results(tmp_path / "nope") is None
    p.write_text('{"results": []}')
    assert system.root_results(p) is None


def test_self_test_gives_way_to_the_window(monkeypatch) -> None:
    rc, out = system._run(["/bin/sh", "-c", "sleep 0.3; nice"], 10.0, background=True)
    assert rc == 0 and int(out) >= 15
    assert system._run(["/bin/sh", "-c", "sleep 5"], 0.2) == (-1, b"TimeoutExpired")
    assert system._run(["/nonexistent"], 1.0) == (-1, b"FileNotFoundError")
