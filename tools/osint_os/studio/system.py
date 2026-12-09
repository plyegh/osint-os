"""Security status (``osint doctor --json``) and network mode for Settings / the TopBar.

Every subprocess uses a fixed argv (no shell), a scrubbed environment, a timeout and a size
limit on its output. Network-mode changes go through the role-③ helper via sudo: protection-
raising changes are NOPASSWD, weakening ones ask for the password in a zenity dialog
(SUDO_ASKPASS) — the browser never sees or handles a password.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404 - fixed argv lists only
import threading
import time
from pathlib import Path
from typing import Any

LIBEXEC = Path("/usr/lib/osint-os")
SELFTEST = LIBEXEC / "selftest" / "run-all"
NET_HELPER = LIBEXEC / "osint-net"
ASKPASS = LIBEXEC / "askpass"
MAX_OUT = 1 << 20
CACHE_TTL = 30.0
NET_ARGS = {"direct": ["tor", "off"], "tor": ["tor", "on"], "tor-strict": ["tor", "strict"]}
_SAFE_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY",
                  "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "USER", "LOGNAME")


def _env(**extra: str) -> dict[str, str]:
    env = {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}
    env.setdefault("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
    env.update(extra)
    return env


def _run(argv: list[str], timeout: float, **env: str) -> tuple[int, bytes]:
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=timeout, check=False,  # nosec B603
                              stdin=subprocess.DEVNULL, env=_env(**env))
    except (OSError, subprocess.TimeoutExpired) as e:
        return -1, str(type(e).__name__).encode()
    return proc.returncode, proc.stdout[:MAX_OUT]


def _norm_state(raw: Any) -> str:
    s = str(raw).lower()
    if s in ("ok", "pass", "passed", "true"):
        return "ok"
    if s in ("warn", "warning", "attention", "skip"):
        return "attention"
    if s in ("fail", "failed", "problem", "error", "false"):
        return "problem"
    return "unknown"


def doctor() -> dict[str, Any]:
    """Normalised self-test: {"overall", "checks":[{"id","state","detail"}], "source"}."""
    checks: list[dict[str, str]] = []
    source = "builtin"
    if SELFTEST.is_file() and os.access(SELFTEST, os.X_OK):
        source = str(SELFTEST)
        rc, out = _run([str(SELFTEST), "--json"], 120.0)
        try:
            data = json.loads(out.decode("utf-8", errors="replace") or "{}")
            for r in data.get("results", [])[:200]:
                checks.append({"id": str(r.get("id", "?"))[:80], "state": _norm_state(r.get("status")),
                               "detail": str(r.get("detail", ""))[:300]})
        except (ValueError, AttributeError):
            checks.append({"id": "selftest", "state": "unknown", "detail": f"unreadable output (rc {rc})"})
    else:
        try:
            from ..core.system_cmds import _builtin_checks
            for c in _builtin_checks():
                checks.append({"id": str(c["check"]), "state": "ok" if c["ok"] else "problem",
                               "detail": str(c["detail"])[:300]})
        except Exception as e:  # noqa: BLE001 - status page must never crash
            checks.append({"id": "doctor", "state": "unknown", "detail": type(e).__name__})
    order = ["ok", "unknown", "attention", "problem"]
    overall = max((c["state"] for c in checks), key=order.index, default="unknown")
    return {"overall": overall, "checks": checks, "source": source, "checked_at": time.time()}


def net_status() -> dict[str, Any]:
    if not NET_HELPER.is_file():
        return {"mode": "unknown", "available": False, "detail": "osint-net not installed"}
    sudo = shutil.which("sudo") or "/usr/bin/sudo"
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


def set_net_mode(mode: str) -> dict[str, Any]:
    if mode not in NET_ARGS:
        raise ValueError("mode must be direct, tor or tor-strict")
    if not NET_HELPER.is_file():
        raise FileNotFoundError("osint-net is only available inside OSINT OS")
    sudo = shutil.which("sudo") or "/usr/bin/sudo"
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
