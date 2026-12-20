from __future__ import annotations

import shutil

import pytest

from osint_os.core import sandbox
from osint_os.core.errors import SandboxUnavailable
from osint_os.core.sandbox import SandboxLimits, build_bwrap_argv, resolve_binary, run_sandboxed

needs_bwrap = pytest.mark.skipif(shutil.which("bwrap") is None, reason="bubblewrap not installed")


def test_argv_structure() -> None:
    argv = build_bwrap_argv("/usr/bin/bwrap", "/usr/bin/tool", ["--", "-evil value"], workdir="/tmp/w",
                            network=False, limits=SandboxLimits(proxy="socks5://127.0.0.1:9050"))
    assert argv[:2] == ["/usr/bin/bwrap", "--unshare-all"] and "--share-net" not in argv
    for flag in ("--die-with-parent", "--new-session", "--clearenv"):
        assert flag in argv
    assert argv[argv.index("--cap-drop") + 1] == "ALL"
    i = argv.index("--ro-bind")
    assert argv[i:i + 3] == ["--ro-bind", "/usr", "/usr"]
    assert ["--tmpfs", "/tmp"] == argv[argv.index("--tmpfs"):argv.index("--tmpfs") + 2]
    assert "/etc/resolv.conf" not in argv            # no DNS config without network
    assert "HTTPS_PROXY" not in argv
    sep = argv.index("--")
    assert argv[sep + 1:] == ["/usr/bin/tool", "--", "-evil value"]
    net = build_bwrap_argv("/usr/bin/bwrap", "/usr/bin/tool", [], workdir="/tmp/w", network=True,
                           limits=SandboxLimits(proxy="socks5://127.0.0.1:9050"))
    # socks5:// is upgraded to socks5h:// so requests-based tools resolve names through the proxy
    assert "--share-net" in net and "/etc/resolv.conf" in net and "socks5h://127.0.0.1:9050" in net
    assert "socks5://127.0.0.1:9050" not in net
    assert "/home" in net and "--bind" in net and "/etc/shadow" not in net


@pytest.mark.parametrize("name", ["rm", "/bin/echo", "-x", "", "../echo"])
def test_binary_must_be_declared(name: str) -> None:
    with pytest.raises(PermissionError):
        resolve_binary(name, ("echo",))


def test_binary_missing() -> None:
    with pytest.raises(FileNotFoundError):
        resolve_binary("definitely-not-a-binary-xyz", ("definitely-not-a-binary-xyz",))


async def test_refuses_without_bwrap(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sandbox, "bwrap_path", lambda: None)
    with pytest.raises(SandboxUnavailable):
        await run_sandboxed(["echo", "hi"], allowed_bins=("echo",))
    monkeypatch.setenv("OSINT_DEV_NO_SANDBOX", "1")
    res = await run_sandboxed(["echo", "hi"], allowed_bins=("echo",))
    assert res.stdout == b"hi\n"


async def test_bad_workdir_names() -> None:
    for name in ("../x", "a/b", ".hidden", "-opt"):
        with pytest.raises(ValueError):
            await run_sandboxed(["echo"], allowed_bins=("echo",), workdir_files={name: b""})


@needs_bwrap
async def test_runs_in_sandbox_with_workdir() -> None:
    res = await run_sandboxed(["cat", "input.txt"], allowed_bins=("cat",), network=False,
                              workdir_files={"input.txt": b"payload; $(id) `x`"})
    assert res.returncode == 0 and res.stdout == b"payload; $(id) `x`" and not res.timed_out


@needs_bwrap
async def test_no_home_and_readonly_usr(tmp_path) -> None:
    res = await run_sandboxed(["ls", "-A", "/home/sandbox"], allowed_bins=("ls",), network=False)
    assert res.returncode == 0 and res.stdout == b""
    res = await run_sandboxed(["touch", "/usr/x"], allowed_bins=("touch",), network=False)
    assert res.returncode != 0
    res = await run_sandboxed(["cat", "/etc/shadow"], allowed_bins=("cat",), network=False)
    assert res.returncode != 0


@needs_bwrap
async def test_env_is_clean(monkeypatch) -> None:
    monkeypatch.setenv("SECRET_TOKEN", "leak")
    res = await run_sandboxed(["env"], allowed_bins=("env",), network=False)
    assert b"SECRET_TOKEN" not in res.stdout and b"HOME=/home/sandbox" in res.stdout


@needs_bwrap
async def test_timeout_kills() -> None:
    res = await run_sandboxed(["sleep", "30"], allowed_bins=("sleep",), timeout=0.5, network=False)
    assert res.timed_out and res.returncode != 0


@needs_bwrap
async def test_output_cap_and_stdin() -> None:
    res = await run_sandboxed(["head", "-c", "100000", "/dev/zero"], allowed_bins=("head",),
                              network=False, limits=SandboxLimits(max_stdout=1000, max_stderr=1000))
    assert len(res.stdout) == 1000
    res = await run_sandboxed(["cat"], allowed_bins=("cat",), stdin=b"from stdin", network=False)
    assert res.stdout == b"from stdin"
