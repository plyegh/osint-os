"""Security status (``osint doctor --json``) and network mode for Settings / the TopBar.

Every subprocess uses a fixed argv (no shell), a scrubbed environment, a timeout and a size
limit on its output. Network-mode changes go through the role-③ helper via sudo: protection-
raising changes are NOPASSWD, weakening ones ask for the password in a zenity dialog
(SUDO_ASKPASS) — the browser never sees or handles a password.
"""
from __future__ import annotations

import contextlib
import json
import os
import stat
import subprocess  # nosec B404 - fixed argv lists only
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from ..config import read_net_mode

SUDO = "/usr/bin/sudo"   # absolute: never resolve sudo through $PATH

LIBEXEC = Path("/usr/lib/osint-os")
SELFTEST = LIBEXEC / "selftest" / "run-all"
ROOT_RESULTS = Path("/run/osint-os/selftest.json")   # root's own self-test at boot (contract C6)
MAX_CHECKS = 5000
NET_HELPER = LIBEXEC / "osint-net"
MODE_FILE = Path("/run/osint-os/net-mode")
ASKPASS = LIBEXEC / "askpass"
MAX_OUT = 1 << 20
CACHE_TTL = 30.0
NET_ARGS = {"direct": ["tor", "off"], "tor": ["tor", "on"], "tor-strict": ["tor", "strict"]}
_SAFE_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY",
                  "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "USER", "LOGNAME")


LIVE_MEDIUM = Path("/run/live/medium")


def is_live() -> bool:
    """Started from the USB stick or the ISO: what is saved is gone when the computer is switched off."""
    return LIVE_MEDIUM.exists()


def _env(**extra: str) -> dict[str, str]:
    env = {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}
    env.setdefault("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
    env.update(extra)
    return env


def _run(argv: list[str], timeout: float, *, background: bool = False, **env: str) -> tuple[int, bytes]:
    """``background``: it gives way to the window, so typing stays quick on a slow computer."""
    try:
        with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,  # nosec B603
                              stdin=subprocess.DEVNULL, env=_env(**env)) as proc:
            if background:
                with contextlib.suppress(OSError):
                    os.setpriority(os.PRIO_PROCESS, proc.pid, 15)      # what it starts inherits this
            try:
                out, _ = proc.communicate(timeout=timeout)
            except BaseException:
                proc.kill()
                raise
    except (OSError, subprocess.TimeoutExpired) as e:
        return -1, str(type(e).__name__).encode()
    return proc.returncode, out[:MAX_OUT]


def _norm_state(raw: Any) -> str:
    s = str(raw).lower()
    if s in ("ok", "pass", "passed", "true"):
        return "ok"
    if s in ("warn", "warning", "attention"):
        return "attention"
    if s in ("fail", "failed", "problem", "error", "false"):
        return "problem"
    if s in ("skip", "info"):          # could not check / property of the machine: neutral
        return s
    return "unknown"


def _checks(data: Any) -> list[dict[str, str]]:
    """Results of a self-test JSON document. Every result counts: a FAIL is never cut off."""
    rows = data.get("results") if isinstance(data, dict) else None
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        raise ValueError("unexpected self-test output")
    out = [{"id": str(r.get("id", "?"))[:80], "state": _norm_state(r.get("state", r.get("status"))),
            "detail": str(r.get("message", r.get("detail", "")))[:300]} for r in rows[:MAX_CHECKS]]
    if len(rows) > MAX_CHECKS:
        out.append({"id": "selftest", "state": "attention",
                    "detail": f"{len(rows) - MAX_CHECKS} more results not shown"})
    return out


def root_results(path: Path | None = None) -> tuple[float, list[dict[str, str]]] | None:
    """(time, checks) of the root self-test, or None. Only a file that root alone can write."""
    try:
        fd = os.open(path or ROOT_RESULTS, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            return None
        try:
            data = json.loads(fh.read(MAX_OUT).decode("utf-8", errors="replace"))
            at = data.get("ts") or datetime.fromisoformat(data["checked_at"]).timestamp()
            return float(at), _checks(data)
        except (ValueError, KeyError, TypeError, AttributeError, OSError):
            return None


def merge_checks(own: list[dict[str, str]], root: list[dict[str, str]]) -> list[dict[str, str]]:
    """The desktop user's results are fresh but cannot check everything: root's results fill the
    checks that were skipped or are missing. A current result is never replaced by an older one."""
    worst = {"problem": 0, "attention": 1, "unknown": 2}
    known: dict[str, dict[str, str]] = {}
    for c in sorted(root, key=lambda c: worst.get(c["state"], 3)):   # one id, several lines
        known.setdefault(c["id"], c)
    out = [known.pop(c["id"], c) if c["state"] == "skip" else c for c in own]
    have = {c["id"] for c in out}
    return out + [c for i, c in known.items() if i not in have]


def doctor() -> dict[str, Any]:
    """Normalised self-test: {"overall", "checks":[{"id","state","detail"}], "source",
    "checked_at", "root_checked_at"}. ``skip`` and ``info`` never raise attention."""
    checks: list[dict[str, str]] = []
    source = "builtin"
    root = None
    if SELFTEST.is_file() and os.access(SELFTEST, os.X_OK):
        source = str(SELFTEST)
        rc, out = _run([str(SELFTEST), "--json"], 120.0, background=True)
        try:
            checks = _checks(json.loads(out.decode("utf-8", errors="replace") or "{}"))
        except ValueError:
            late = out == b"TimeoutExpired"
            checks = [{"id": "selftest.timeout" if late else "selftest.unreadable", "state": "unknown",
                       "detail": "not finished in time" if late else f"unreadable output (rc {rc})"}]
        root = root_results()
        if root is not None:
            if rc == -1:                 # slow computer: root's results after the start are complete
                checks = []
            checks = merge_checks(checks, root[1])
    else:
        try:
            from ..core.system_cmds import _builtin_checks
            for c in _builtin_checks():
                checks.append({"id": str(c["check"]), "state": "ok" if c["ok"] else "problem",
                               "detail": str(c["detail"])[:300]})
        except Exception as e:  # noqa: BLE001 - status page must never crash
            checks.append({"id": "doctor", "state": "unknown", "detail": type(e).__name__})
    order = ["ok", "unknown", "attention", "problem"]
    overall = max((c["state"] for c in checks if c["state"] in order), key=order.index, default="unknown")
    return {"overall": overall, "checks": checks, "source": source, "checked_at": time.time(),
            "root_checked_at": root[0] if root else None}


def net_status() -> dict[str, Any]:
    if not NET_HELPER.is_file():
        return {"mode": "unknown", "available": False, "detail": "osint-net not installed"}
    sudo = SUDO
    rc, out = _run([sudo, "-n", str(NET_HELPER), "status", "--json"], 20.0)
    try:
        d = json.loads(out.decode("utf-8", errors="replace"))
    except ValueError:
        return {"mode": "unknown", "available": True, "detail": f"status failed (rc {rc})"}
    mode = str(d.get("mode", "unknown"))
    if mode == "tor" and d.get("tor_strict") is True:
        mode = "tor-strict"
    return {"mode": mode if mode in NET_ARGS else "unknown", "available": True,
            "tor": str(d.get("tor", "")), "lan": str(d.get("lan", "")),
            "firewall": str(d.get("firewall", ""))}


def net_mode() -> dict[str, Any]:
    """The mode alone, at once (contract P3): it does not wait for the self-test. ``osint-net`` takes it from
    the same file; whether strict is enforced only the firewall knows, so there it is asked."""
    if not NET_HELPER.is_file():
        return net_status()
    mode = read_net_mode(MODE_FILE)
    return net_status() if mode == "tor-strict" else {"mode": mode, "available": True}


def set_net_mode(mode: str) -> dict[str, Any]:
    if mode not in NET_ARGS:
        raise ValueError("mode must be direct, tor or tor-strict")
    if not NET_HELPER.is_file():
        raise FileNotFoundError("osint-net is only available inside OSINT OS")
    sudo = SUDO
    rc, _ = _run([sudo, "-A", str(NET_HELPER), *NET_ARGS[mode]], 180.0, SUDO_ASKPASS=str(ASKPASS))
    if rc != 0:
        raise PermissionError("network mode change failed or was cancelled")
    return net_status()


class SystemCache:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._val: dict[str, Any] | None = None
        self._at = 0.0

    def get(self, refresh: bool = False) -> dict[str, Any]:
        with self._lock:
            if refresh or self._val is None or time.monotonic() - self._at > CACHE_TTL:
                self._val = {"doctor": doctor(), "net": net_status()}
                self._at = time.monotonic()
            return self._val

    def invalidate(self) -> None:
        with self._lock:
            self._val = None
