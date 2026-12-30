from __future__ import annotations

import platform
import shutil

import pytest

from osint_os.core import sandbox, seccomp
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
    assert argv[sep + 1] == "/usr/bin/prlimit" and argv[-4:] == ["--", "/usr/bin/tool", "--", "-evil value"]
    assert argv[argv.index("OMP_THREAD_LIMIT") + 1] == "1"
    net = build_bwrap_argv("/usr/bin/bwrap", "/usr/bin/tool", [], workdir="/tmp/w", network=True,
                           limits=SandboxLimits(proxy="socks5://127.0.0.1:9050"))
    # socks5:// is upgraded to socks5h:// so requests-based tools resolve names through the proxy
    assert "--share-net" in net and "/etc/resolv.conf" in net and "socks5h://127.0.0.1:9050" in net
    assert "socks5://127.0.0.1:9050" not in net
    assert "/home" in net and "--bind" not in net and "/etc/shadow" not in net   # no host writes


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


# ------------------------------------------------------------------ limits, own binds, old directories
def test_only_one_file_of_theharvester_is_visible() -> None:
    def argv(tool: str) -> str:
        return " ".join(build_bwrap_argv("bwrap", f"/usr/bin/{tool}", [], workdir="/tmp/w", network=True,
                                         limits=SandboxLimits()))
    path = "/etc/theHarvester/proxies.yaml"
    assert f"--ro-bind-try {path} {path}" in argv("theHarvester")
    assert "api-keys" not in argv("theHarvester") and "/etc/theHarvester " not in argv("theHarvester")
    assert "theHarvester" not in argv("maigret")


PY = "/usr/bin/python3"


@needs_bwrap
@pytest.mark.skipif(not shutil.which("python3", path="/usr/bin"), reason="no system python3")
async def test_limits_stop_memory_files_and_user_namespaces() -> None:
    async def py(code: str, **kw):
        return await run_sandboxed(["python3", "-c", code], allowed_bins=("python3",), network=False, **kw)
    r = await py("b = [bytearray(100 << 20) for _ in range(60)]; print('allocated')")
    assert r.returncode != 0 and b"MemoryError" in r.stderr
    r = await py("import os\nfor i in range(4):\n  with open(f'f{i}', 'wb') as f:\n    for _ in range(400): "
                 "f.write(bytes(1 << 20))\nprint('filled')")
    assert r.returncode != 0 and b"filled" not in r.stdout
    r = await py("open('/x', 'w')")
    assert b"Read-only" in r.stderr
    r = await py("import resource as r; print(r.getrlimit(r.RLIMIT_NPROC)[1], r.getrlimit(r.RLIMIT_CORE)[1]);"
                 "r.setrlimit(r.RLIMIT_AS, (r.RLIM_INFINITY,) * 2)")
    assert r.stdout == b"512 0\n" and r.returncode != 0


@needs_bwrap
@pytest.mark.skipif(not shutil.which("unshare", path="/usr/bin"), reason="no unshare")
async def test_no_nested_user_namespace() -> None:
    if not sandbox.userns_can_be_disabled(shutil.which("bwrap") or ""):
        pytest.skip("bubblewrap cannot disable user namespaces here")
    r = await run_sandboxed(["unshare", "-Ur", "true"], allowed_bins=("unshare",), network=False)
    assert r.returncode != 0


async def test_falls_back_when_bwrap_refuses_disable_userns(tmp_path, monkeypatch) -> None:
    fake = tmp_path / "bwrap"
    fake.write_text("#!/bin/sh\nexit 1\n")
    fake.chmod(0o755)
    assert not sandbox.userns_can_be_disabled(str(fake))
    argv = build_bwrap_argv(str(fake), "/usr/bin/tool", [], workdir="/tmp/w", network=False,
                            limits=SandboxLimits(), disable_userns=False)
    assert "--disable-userns" not in argv and "--unshare-all" in argv


def test_sweep_removes_only_our_dead_directories(tmp_path) -> None:
    import os

    from osint_os.core.fsutil import boot_and_start
    mine = tmp_path / f"osint-sbx-{os.getpid()}-{boot_and_start()[1]}-abcdefgh"
    dead = tmp_path / f"osint-sbx-{os.getpid()}-1-abcdefgh"          # same pid, another process
    old, new = tmp_path / "osint-sbx-aaaaaaaa", tmp_path / "osint-sbx-bbbbbbbb"
    other = tmp_path / "osint-sbx-notes"
    target = tmp_path / "precious"
    for d in (mine, dead, old, new, other, target):
        d.mkdir()
        (d / "f").write_text("x")
    os.utime(old, (1, 1))
    link = tmp_path / f"osint-sbx-{os.getpid()}-2-abcdefgh"
    link.symlink_to(target)
    (dead / "out").symlink_to(target)
    assert sandbox.sweep_old_dirs(tmp_path) == 2
    assert not dead.exists() and not old.exists()
    assert mine.exists() and new.exists() and other.exists() and link.is_symlink()
    assert (target / "f").read_text() == "x"


async def test_work_directory_is_removed_and_named_after_the_process(monkeypatch, tmp_path) -> None:
    import tempfile
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(sandbox, "bwrap_path", lambda: None)
    monkeypatch.setenv("OSINT_DEV_NO_SANDBOX", "1")
    r = await run_sandboxed(["pwd"], allowed_bins=("pwd",))
    assert f"osint-sbx-{__import__('os').getpid()}-" in r.stdout.decode() and not list(tmp_path.iterdir())


@needs_bwrap
@pytest.mark.skipif(not seccomp.program(False), reason="no filter for this processor")
@pytest.mark.parametrize("network", [False, True])
async def test_system_calls_that_no_tool_needs_are_refused(network) -> None:
    calls = seccomp.CALLS[platform.machine()][2]
    refused = [calls["keyctl"], calls["ptrace"], calls["bpf"], 425]
    code = ("import ctypes, socket\n"
            "print([x.split()[1] for x in open('/proc/self/status') if x.startswith('Seccomp:')][0])\n"
            "c = ctypes.CDLL(None, use_errno=True)\n"
            f"for n in {refused}:\n"
            "    print(c.syscall(n, 0, 0, 0, 0, 0), ctypes.get_errno())\n"
            "for f in (1, 2, 16, 17, 38, 40):\n"
            "    try: socket.socket(f, 3 if f == 16 else 1).close(); print(f, 'open')\n"
            "    except OSError as e: print(f, e.errno)\n")
    r = await run_sandboxed(["python3", "-c", code], allowed_bins=("python3",), network=network)
    lines = r.stdout.decode().splitlines()
    assert lines[:5] == ["2"] + ["-1 1"] * 4, r.stderr
    assert lines[5:] == ["1 open", "2 open", "16 open" if network else "16 97",
                         "17 97", "38 97", "40 97"]
