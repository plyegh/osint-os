"""Keyring access (secret-tool mocked): value only on stdin, never argv / output / logs."""
from __future__ import annotations

import logging
import re
import subprocess
from pathlib import Path

import pytest

from osint_os import cli
from osint_os.core import secrets_store as ss

VALUE = "sk-TEST-very-secret-value-0123456789"
MODULES_DIR = Path(ss.__file__).resolve().parents[1] / "modules"


class FakeSecretTool:
    """Stands in for subprocess.run(secret-tool ...) with an in-memory keyring."""

    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.calls: list[dict] = []
        self.fail_store = False

    def __call__(self, argv, **kw):
        self.calls.append({"argv": list(argv), **kw})
        assert kw.get("shell") is not True
        verb = argv[1]
        name = argv[argv.index("key") + 1]
        if verb == "store":
            if self.fail_store:
                return subprocess.CompletedProcess(argv, 1, b"", b"Cannot create an item: " + kw["input"])
            self.store[name] = kw["input"].decode()
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        if verb == "lookup":
            if name in self.store:
                return subprocess.CompletedProcess(argv, 0, self.store[name].encode(), b"")
            return subprocess.CompletedProcess(argv, 1, b"", b"")
        if verb == "clear":
            self.store.pop(name, None)
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        raise AssertionError(argv)


@pytest.fixture
def tool(monkeypatch: pytest.MonkeyPatch) -> FakeSecretTool:
    fake = FakeSecretTool()
    monkeypatch.setattr(ss.shutil, "which", lambda name, *a, **k: "/usr/bin/secret-tool"
                        if name == "secret-tool" else None)
    monkeypatch.setattr(ss.subprocess, "run", fake)
    return fake


def _argv_text(tool: FakeSecretTool) -> str:
    return "\n".join(" ".join(c["argv"]) for c in tool.calls)


def test_source_keys_cover_every_ctx_secret_name_in_modules() -> None:
    used: set[str] = set()
    for py in MODULES_DIR.rglob("*.py"):
        used |= set(re.findall(r"""\.secret\(\s*["']([a-z0-9_.-]+)["']""", py.read_text()))
        for decl in re.findall(r"requires_secrets\s*=\s*\(([^)]*)\)", py.read_text()):
            used |= set(re.findall(r"""["']([a-z0-9_.-]+)["']""", decl))
    missing = used - set(ss.SOURCE_KEYS)
    assert not missing, f"add to SOURCE_KEYS: {sorted(missing)}"
    assert "shodan_api_key" in ss.SOURCE_KEYS
    assert all(desc and "\n" not in desc for desc in ss.SOURCE_KEYS.values())
    assert not [k for k in ss.SOURCE_KEYS if k.startswith("llm.")]


def test_store_has_delete_roundtrip_value_only_on_stdin(tool: FakeSecretTool) -> None:
    assert not ss.has_secret("github_token")
    ss.store_secret("github_token", f"  {VALUE}\n".strip())
    store = [c for c in tool.calls if c["argv"][1] == "store"][0]
    assert store["input"] == VALUE.encode()
    assert "--label=OSINT OS: github_token" in store["argv"]
    assert store["argv"][-4:] == ["service", "osint-os", "key", "github_token"]
    assert ss.has_secret("github_token") is True
    assert ss.lookup_secret("github_token") == VALUE
    assert ss.delete_secret("github_token") is True
    assert ss.delete_secret("github_token") is False
    assert not ss.has_secret("github_token")
    assert VALUE not in _argv_text(tool)


@pytest.mark.parametrize("name", ["llm.anthropic", "llm.openai", "not_a_source", "-x", "../x", ""])
def test_store_and_delete_refuse_non_source_keys(tool: FakeSecretTool, name: str) -> None:
    with pytest.raises(ValueError):
        ss.store_secret(name, VALUE)
    with pytest.raises(ValueError):
        ss.delete_secret(name)
    assert not tool.calls


@pytest.mark.parametrize("value", ["", "   ", "a\nb", "a\0b", "x" * 4097, "é" * 2049])
def test_store_rejects_bad_values(tool: FakeSecretTool, value: str) -> None:
    with pytest.raises(ValueError) as e:
        ss.store_secret("otx_api_key", value)
    assert value.strip() == "" or value not in str(e.value)
    assert not tool.calls


def test_store_accepts_max_size(tool: FakeSecretTool) -> None:
    ss.store_secret("otx_api_key", "k" * 4096)
    assert tool.store["otx_api_key"] == "k" * 4096


def test_missing_secret_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ss.shutil, "which", lambda *a, **k: None)
    assert not ss.keyring_available() and not ss.has_secret("github_token")
    with pytest.raises(RuntimeError, match="secret-tool"):
        ss.store_secret("github_token", VALUE)
    with pytest.raises(RuntimeError):
        ss.delete_secret("github_token")


def test_store_failure_does_not_echo_output(tool: FakeSecretTool) -> None:
    tool.fail_store = True
    with pytest.raises(RuntimeError) as e:
        ss.store_secret("github_token", VALUE)
    assert VALUE not in str(e.value)


def test_secret_allowed() -> None:
    class M:
        requires_secrets = ("demo_key",)
    assert ss.secret_allowed(M, "demo_key")
    assert ss.secret_allowed(M, "github_token")          # shared optional source key
    assert not ss.secret_allowed(M, "llm.anthropic")
    assert not ss.secret_allowed(M, "something_else")

    class Bad:
        requires_secrets = ("llm.openai",)
    assert not ss.secret_allowed(Bad, "llm.openai")        # never, even when declared


# ------------------------------------------------------------------ CLI `osint keys`
def _run(capsys, *argv: str) -> tuple[int, str, str]:
    rc = cli.main(list(argv))
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


class _Stdin:
    def __init__(self, data: bytes, tty: bool = False) -> None:
        import io
        self.buffer = io.BytesIO(data)
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def test_cli_keys_set_from_stdin_list_rm(tool, capsys, caplog, monkeypatch) -> None:
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr("sys.stdin", _Stdin(VALUE.encode() + b"\n"))
    rc, out, err = _run(capsys, "keys", "set", "urlscan_api_key")
    assert rc == 0 and "stored urlscan_api_key" in out
    assert tool.store["urlscan_api_key"] == VALUE

    rc, out, err = _run(capsys, "keys", "list")
    assert rc == 0
    line = [ln for ln in out.splitlines() if ln.startswith("urlscan_api_key")][0]
    assert " set " in line and "unset" not in line
    assert "unset" in [ln for ln in out.splitlines() if ln.startswith("github_token")][0]
    rc, out_json, _ = _run(capsys, "keys", "list", "--json")
    rows = [__import__("json").loads(x) for x in out_json.splitlines()]
    assert {r["name"] for r in rows} == set(ss.SOURCE_KEYS)
    assert all(set(r) == {"name", "description", "state"} for r in rows)

    rc, out2, _ = _run(capsys, "keys", "rm", "urlscan_api_key")
    assert rc == 0 and "removed" in out2
    rc, out3, _ = _run(capsys, "keys", "rm", "urlscan_api_key")
    assert rc == 2 and "was not set" in out3

    everything = out + out_json + out2 + out3 + err + caplog.text + _argv_text(tool)
    assert VALUE not in everything


def test_cli_keys_set_tty_uses_getpass(tool, capsys, monkeypatch) -> None:
    monkeypatch.setattr("sys.stdin", _Stdin(b"", tty=True))
    prompts = []
    monkeypatch.setattr("getpass.getpass", lambda prompt="": prompts.append(prompt) or VALUE)
    rc, out, err = _run(capsys, "keys", "set", "github_token")
    assert rc == 0 and prompts and "hidden" in prompts[0]
    assert tool.store["github_token"] == VALUE and VALUE not in out + err


def test_cli_keys_refuses_value_on_argv_and_unknown_names(tool, capsys, monkeypatch) -> None:
    with pytest.raises(SystemExit) as e:         # there is no positional for the value
        cli.main(["keys", "set", "github_token", VALUE])
    assert e.value.code == 1
    assert VALUE not in capsys.readouterr().out
    rc, _, err = _run(capsys, "keys", "set", "llm.anthropic")
    assert rc == 2 and "unknown key" in err
    rc, _, err = _run(capsys, "keys", "rm")
    assert rc == 1
    monkeypatch.setattr("sys.stdin", _Stdin(b"x" * 5000))
    rc, _, err = _run(capsys, "keys", "set", "github_token")
    assert rc == 1 and "longer" in err
    monkeypatch.setattr("sys.stdin", _Stdin(b"\n"))
    rc, _, err = _run(capsys, "keys", "set", "github_token")
    assert rc == 1 and "empty" in err
    assert not tool.store


def test_cli_keys_secret_tool_missing(capsys, monkeypatch) -> None:
    monkeypatch.setattr(ss.shutil, "which", lambda *a, **k: None)
    rc, out, err = _run(capsys, "keys", "list")
    assert rc == 0 and "unknown" in out and "secret-tool" in err
    monkeypatch.setattr("sys.stdin", _Stdin(VALUE.encode()))
    rc, out, err = _run(capsys, "keys", "set", "github_token")
    assert rc == 1 and "secret-tool" in err and VALUE not in out + err
