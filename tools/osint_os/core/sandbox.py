"""Run external tools in a bubblewrap sandbox: no shell, argv list, everything unshared
(network optional), all capabilities dropped, read-only /usr and a minimal /etc, private
tmpfs /tmp and HOME, a private workdir, wall-clock timeout with process-group kill and
bounded output capture."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import shutil
import signal
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from .errors import SandboxUnavailable
from .fsutil import private_umask, write_private
from .module import BinResult

log = logging.getLogger(__name__)

_FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SANDBOX_HOME = "/home/sandbox"
WORKDIR = "/work"
SAFE_PATH = "/usr/local/bin:/usr/bin:/bin"
# minimal /etc: TLS trust, name resolution, time zone, python alternatives
ETC_FILES = ("/etc/ssl", "/etc/ca-certificates", "/etc/pki", "/etc/alternatives", "/etc/localtime",
             "/etc/nsswitch.conf", "/etc/hosts", "/etc/host.conf", "/etc/gai.conf", "/etc/mime.types",
             "/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d")
NET_ETC_FILES = ("/etc/resolv.conf",)


# Tools whose own CLI flag routes ALL their traffic (incl. name resolution) through a SOCKS
# proxy: binary -> (flag, URL scheme the tool understands with remote DNS). maigret uses
# aiohttp-socks (socks5:// already resolves on the proxy; it rejects socks5h://); sherlock uses
# requests, where only socks5h:// resolves on the proxy. Everything else ignores or only partly
# honours *_PROXY variables (aiohttp ignores SOCKS env proxies) and is refused in plain Tor mode.
NATIVE_PROXY_FLAGS: dict[str, tuple[str, str]] = {
    "maigret": ("--proxy", "socks5"),
    "sherlock": ("--proxy", "socks5h"),
}


@dataclass(frozen=True, slots=True)
class SandboxLimits:
    max_stdout: int = 50_000_000
    max_stderr: int = 5_000_000
    extra_ro_binds: tuple[str, ...] = ("/opt/osint-os/tools",)
    proxy: str = ""
    tor: bool = False           # traffic must go through Tor (Tor mode or the Tor proxy)
    tor_strict: bool = False    # the firewall lets only the Tor daemon egress (fails closed)


def remote_dns_proxy(proxy: str, scheme: str = "socks5h") -> str:
    """``socks5://h:p`` -> ``socks5h://h:p`` (names resolved by the proxy, not locally)."""
    head, sep, rest = proxy.partition("://")
    if sep and head.lower() in ("socks5", "socks5h"):
        return f"{scheme}://{rest}"
    return proxy


def tor_argv(argv: list[str], limits: SandboxLimits) -> list[str]:
    """Policy for a networked external tool while traffic must go through Tor.

    tor-strict: allowed unchanged (the firewall rejects any non-Tor egress). Plain Tor mode:
    only tools with a native proxy flag run, with that flag injected; everything else would
    resolve / connect on its own and bypass Tor, so it is refused.
    """
    if not limits.tor or limits.tor_strict:
        return argv
    native = NATIVE_PROXY_FLAGS.get(argv[0])
    if native is None or not limits.proxy.lower().startswith(("socks5://", "socks5h://")):
        raise PermissionError(
            f"{argv[0]!r} cannot be forced through Tor in Tor mode (it would resolve names and "
            "connect directly, bypassing Tor); use tor-strict (OSINT Studio network settings or "
            "`sudo /usr/lib/osint-os/osint-net tor strict`), where the firewall only lets Tor "
            "reach the network")
    flag = native[0]
    head = argv[1:argv.index("--")] if "--" in argv else argv[1:]
    if any(a == flag or a.startswith(flag + "=") for a in head):
        raise PermissionError(f"{argv[0]}: {flag} is set by the engine in Tor mode")
    return [argv[0], flag, remote_dns_proxy(limits.proxy, native[1]), *argv[1:]]


def dev_no_sandbox() -> bool:
    return os.environ.get("OSINT_DEV_NO_SANDBOX") == "1"


def bwrap_path() -> str | None:
    return shutil.which("bwrap")


def sandbox_available() -> bool:
    return bwrap_path() is not None


def find_binary(name: str) -> str | None:
    """Path of an external tool, or None. Only system locations (visible inside the sandbox);
    the caller's PATH is not trusted (except in the OSINT_DEV_NO_SANDBOX developer mode)."""
    if not name or "/" in name or name.startswith("-"):
        return None
    path = shutil.which(name, path=SAFE_PATH + ":/opt/osint-os/bin")
    if path is None and dev_no_sandbox():
        path = shutil.which(name)
    return path


def resolve_binary(name: str, allowed: tuple[str, ...] | frozenset[str]) -> str:
    if not name or "/" in name or name.startswith("-") or name not in allowed:
        raise PermissionError(f"binary {name!r} is not declared in Module.requires_bins")
    path = find_binary(name)
    if path is None:
        raise FileNotFoundError(f"required binary {name!r} not found")
    return path


def _env(limits: SandboxLimits, network: bool) -> dict[str, str]:
    env = {"PATH": SAFE_PATH, "HOME": SANDBOX_HOME, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
           "TMPDIR": "/tmp", "NO_COLOR": "1"}  # nosec B108 - private tmpfs inside the sandbox
    if network and limits.proxy:
        proxy = remote_dns_proxy(limits.proxy)      # socks5:// would let requests resolve locally
        for k in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"):
            env[k] = proxy
    return env


def build_bwrap_argv(bwrap: str, binary: str, args: list[str], *, workdir: str, network: bool,
                     limits: SandboxLimits) -> list[str]:
    argv = [bwrap, "--unshare-all"]
    if network:
        # Known limitation (review L-10): --share-net shares the host network namespace, so a
        # networked tool can reach host loopback listeners. The engine never trusts loopback
        # services by port alone (Ollama owner check, gateway on a unix socket with
        # SO_PEERCRED); a per-tool netns (pasta/slirp4netns) or an nftables cgroup rule is
        # tracked for the OS layer. network=False tools get an empty netns (--unshare-all).
        argv.append("--share-net")
    argv += ["--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
             "--ro-bind", "/usr", "/usr"]
    for link in ("bin", "sbin", "lib", "lib32", "lib64", "libx32"):
        target = Path("/") / link
        if target.is_symlink():
            argv += ["--symlink", os.readlink(target), f"/{link}"]
        elif target.is_dir():
            argv += ["--ro-bind", str(target), f"/{link}"]
    for p in ETC_FILES + (NET_ETC_FILES if network else ()):
        argv += ["--ro-bind-try", p, p]
    for p in limits.extra_ro_binds:
        argv += ["--ro-bind-try", p, p]
    argv += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home",  # nosec B108
             "--dir", SANDBOX_HOME, "--bind", workdir, WORKDIR, "--chdir", WORKDIR]
    for k, v in _env(limits, network).items():
        argv += ["--setenv", k, v]
    return [*argv, "--", binary, *args]


def _populate(workdir: Path, files: Mapping[str, bytes] | None) -> None:
    for name, data in (files or {}).items():
        if not _FILE_RE.fullmatch(name):
            raise ValueError(f"invalid workdir file name {name!r}")
        write_private(workdir / name, bytes(data))


async def _drain(stream: asyncio.StreamReader | None, cap: int) -> bytes:
    if stream is None:
        return b""
    buf = bytearray()
    while chunk := await stream.read(65536):
        if len(buf) < cap:
            buf += chunk[: cap - len(buf)]
    return bytes(buf)


def _kill_group(proc: asyncio.subprocess.Process) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(proc.pid, signal.SIGKILL)


async def run_sandboxed(argv: list[str], *, allowed_bins: tuple[str, ...], timeout: float = 300.0,
                        stdin: bytes | None = None, network: bool = True,
                        workdir_files: Mapping[str, bytes] | None = None,
                        limits: SandboxLimits | None = None) -> BinResult:
    limits = limits or SandboxLimits()
    if not argv or not all(isinstance(a, str) for a in argv):
        raise TypeError("argv must be a non-empty list of str")
    if any("\0" in a for a in argv):
        raise ValueError("NUL byte in argv")
    binary = resolve_binary(argv[0], allowed_bins)
    bwrap = bwrap_path()
    with private_umask():
        tmp = tempfile.mkdtemp(prefix="osint-sbx-")
    try:
        _populate(Path(tmp), workdir_files)
        if bwrap is not None:
            cmd = build_bwrap_argv(bwrap, binary, argv[1:], workdir=tmp, network=network, limits=limits)
            env: dict[str, str] | None = {"PATH": SAFE_PATH}
            cwd = None
        elif dev_no_sandbox():
            log.warning("OSINT_DEV_NO_SANDBOX=1: running %s WITHOUT a sandbox (development only)", argv[0])
            cmd, env, cwd = [binary, *argv[1:]], _env(limits, network), tmp
            env["HOME"] = tmp
        else:
            raise SandboxUnavailable("bubblewrap (bwrap) is not installed; refusing to run "
                                     f"{argv[0]!r} unsandboxed (set OSINT_DEV_NO_SANDBOX=1 for development)")
        # argv list, no shell; binary resolved from requires_bins (B603 is the intended pattern)
        proc = await asyncio.create_subprocess_exec(  # nosec B603
            *cmd, stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=env, cwd=cwd,
            start_new_session=True)
        return await _communicate(proc, stdin, timeout, limits)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


async def _communicate(proc: asyncio.subprocess.Process, stdin: bytes | None, timeout: float,
                       limits: SandboxLimits) -> BinResult:
    async def feed() -> None:
        if proc.stdin is None:
            return
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            if stdin:
                proc.stdin.write(stdin)
                await proc.stdin.drain()
            proc.stdin.close()

    out_t = asyncio.ensure_future(_drain(proc.stdout, limits.max_stdout))
    err_t = asyncio.ensure_future(_drain(proc.stderr, limits.max_stderr))
    timed_out = False
    try:
        async with asyncio.timeout(max(0.1, timeout)):
            await feed()
            await proc.wait()
    except TimeoutError:
        timed_out = True
        _kill_group(proc)
        await proc.wait()
    except BaseException:
        _kill_group(proc)
        with contextlib.suppress(Exception):
            await proc.wait()
        out_t.cancel()
        err_t.cancel()
        raise
    try:
        async with asyncio.timeout(5):
            stdout, stderr = await asyncio.gather(out_t, err_t)
    except TimeoutError:   # a grandchild kept the pipes open
        _kill_group(proc)
        out_t.cancel()
        err_t.cancel()
        stdout, stderr = b"", b""
    return BinResult(returncode=proc.returncode if proc.returncode is not None else -9,
                     stdout=stdout, stderr=stderr, timed_out=timed_out)
