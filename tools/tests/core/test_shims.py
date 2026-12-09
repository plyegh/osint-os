"""L-9: the gitcolombo shim refuses non-public hosts and ignores the user's git config."""
from __future__ import annotations

import importlib.util
import socket
import sys
import types
from pathlib import Path

import pytest

SHIM = Path(__file__).resolve().parents[3] / "installer" / "shims" / "gitcolombo.py"


@pytest.fixture
def shim(monkeypatch):
    stub = types.ModuleType("gitcolombo")
    stub._clone_target_dir = lambda url: url.rstrip("/").rsplit("/", 1)[-1]
    monkeypatch.setitem(sys.modules, "gitcolombo", stub)
    spec = importlib.util.spec_from_file_location("osint_gitcolombo_shim", SHIM)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def gai(addr):
    def f(host, port, *a, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, port))]
    return f


@pytest.mark.parametrize("host", ["127.0.0.1", "192.168.1.1", "2130706433", "0x7f.1", "[::1]", "localhost",
                                  "intranet", "nas.local", "router.home.arpa", "x.onion"])
def test_literal_and_local_hosts_refused(shim, host) -> None:
    assert not shim._host_ok(host, resolve=gai("93.184.215.14"))


def test_resolution_must_be_public(shim) -> None:
    assert shim._host_ok("github.com", resolve=gai("140.82.121.3"))
    assert not shim._host_ok("rebind.example.org", resolve=gai("10.0.0.1"))
    assert not shim._host_ok("meta.example.org", resolve=gai("169.254.169.254"))


def test_clone_env_and_argv(shim, monkeypatch, tmp_path) -> None:
    seen = {}

    def run(argv, **kw):
        seen["argv"], seen["env"] = argv, kw["env"]
        return types.SimpleNamespace(returncode=0)
    monkeypatch.setattr(shim, "_host_ok", lambda h: h == "github.com")
    monkeypatch.setattr(shim.subprocess, "run", run)
    monkeypatch.setenv("GIT_DIR", "/evil")
    assert shim._safe_git_clone("https://github.com/a/b", str(tmp_path)) == str(tmp_path / "b")
    env, argv = seen["env"], seen["argv"]
    assert env["GIT_CONFIG_GLOBAL"] == "/dev/null" and env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_ASKPASS"] == "/bin/false" and "GIT_DIR" not in env and env["HOME"] != str(Path.home())
    assert "credential.helper=" in argv and "http.followRedirects=false" in argv
    assert argv[-3:] == ["--", "https://github.com/a/b", str(tmp_path / "b")]
    seen.clear()
    assert shim._safe_git_clone("https://192.168.1.1/a/b", str(tmp_path)) is None
    assert shim._safe_git_clone("--upload-pack=x", str(tmp_path)) is None
    assert seen == {}
