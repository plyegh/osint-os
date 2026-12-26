"""CLI commands that delegate to other roles' components (net ③, doctor ③/⑬, tools/update ⑨,
ai ⑪, studio ⑫). All subprocess calls use fixed argv lists; nothing goes through a shell."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess  # nosec B404 - argv lists only
import sys
from pathlib import Path
from typing import Any

from .confirm import sanitize

SUDO = "/usr/bin/sudo"   # absolute: never resolve sudo through $PATH

LIBEXEC = Path("/usr/lib/osint-os")
TOOLS_LOCK = Path("/etc/osint-os/tools.lock.json")
UPDATE_BACKUP = Path("/var/lib/osint-os/update-backup")         # installer/update/apply.sh
UPDATE_LOCK = Path("/run/osint-os-update.lock")
TOOLS_DIR = Path("/opt/osint-os/tools")
STUDIO = Path("/usr/local/bin/osint-studio")
_TOOL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
UPDATE_CHECK = "update.interrupted"
EXIT_OK, EXIT_USAGE, EXIT_NOT_FOUND, EXIT_DENIED, EXIT_PARTIAL = 0, 1, 2, 3, 4


def _run(argv: list[str]) -> int:
    try:
        return subprocess.run(argv, check=False).returncode  # nosec B603 - fixed argv, no shell
    except FileNotFoundError:
        print(f"osint: {argv[0]} not found", file=sys.stderr)
        return EXIT_NOT_FOUND


def _interactive() -> bool:
    try:
        return sys.stdin.isatty()
    except (AttributeError, ValueError):
        return False


def _sudo_helper(name: str, args: list[str]) -> int:
    """Run a root helper through sudo. On a terminal, sudo may prompt for the password (the
    helpers that weaken protection, install tools or update the OS are deliberately not
    NOPASSWD, review I-1); without a terminal ``sudo -n`` is used so callers never hang."""
    helper = LIBEXEC / name
    if not helper.exists():
        print(f"osint: {helper} is not installed (only available inside OSINT OS)", file=sys.stderr)
        return EXIT_NOT_FOUND
    sudo = SUDO
    interactive = _interactive()
    rc = _run([sudo, *([] if interactive else ["-n"]), "--", str(helper), *args])
    if rc == 1 and not interactive:
        print(f"osint: '{name}' needs sudo with a password: run it in a terminal", file=sys.stderr)
    return rc


def cmd_net(args: list[str]) -> int:
    return _sudo_helper("osint-net", args)


def cmd_update(check: bool, data: bool = False) -> int:
    args = (["--data"] if data else []) + (["--check"] if check else [])
    return _sudo_helper("osint-update", args)


def _load_lock() -> dict[str, Any]:
    if not TOOLS_LOCK.is_file():
        raise FileNotFoundError(f"{TOOLS_LOCK} not found")
    if TOOLS_LOCK.stat().st_size > 5_000_000:
        raise ValueError("tools lock too large")
    data = json.loads(TOOLS_LOCK.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("tools"), list):
        raise ValueError("malformed tools lock")
    return data


def cmd_tools(action: str, name: str | None, as_json: bool) -> int:
    lock = _load_lock()
    tools = {t.get("name"): t for t in lock["tools"] if isinstance(t, dict)}
    if action == "list":
        for n, t in sorted(tools.items(), key=lambda kv: str(kv[0])):
            row = {"name": n, "version": t.get("version"), "kind": t.get("kind"),
                   "preinstalled": bool(t.get("preinstalled")),
                   "installed": (TOOLS_DIR / str(n)).is_dir() if _TOOL_NAME_RE.fullmatch(str(n)) else False}
            if as_json:
                print(json.dumps(row, ensure_ascii=True))
            else:
                mark = "installed" if row["installed"] else "-"
                print(sanitize(f"{n:24} {row['version']!s:12} {row['kind']!s:8} {mark}"))
        return EXIT_OK
    if action == "install":
        if not name or not _TOOL_NAME_RE.fullmatch(name) or name not in tools:
            print(f"osint: unknown tool {sanitize(str(name))!r} (see `osint tools list`)", file=sys.stderr)
            return EXIT_NOT_FOUND
        return _sudo_helper("install-tool", [name])
    return _sudo_helper("install-tool", ["--verify"])


def _update_runs() -> bool:
    """Whether somebody holds the lock of installer/update/apply.sh. Looked up, not tried: trying it could
    make an update that begins at this moment give up."""
    try:
        st = UPDATE_LOCK.stat()
        name = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"
        return any(name in line.split() for line in Path("/proc/locks").read_text("ascii").splitlines())
    except (OSError, ValueError):
        return False


def interrupted_update() -> str:
    """What to say about an update that did not end, "" when there is nothing to say. ``complete`` is in the
    backup from the first change of the system to the last one; the directory belongs to root."""
    try:
        os.lstat(UPDATE_BACKUP)
        if _update_runs():
            return ""
        os.lstat(UPDATE_BACKUP / "complete")
    except PermissionError:
        return ("an update did not end. The system can be half of the old and half of the new version. "
                "Run the same update command again; it puts everything in order")
    except OSError:             # no backup, or one that was not complete yet: nothing had been changed
        return ""
    return ("an update was interrupted after it had begun to change the system. Run the same update command "
            "again: it first puts the previous version back")


def _builtin_checks() -> list[dict[str, Any]]:
    from ..config import load_config
    from .case import cases_root
    from .sandbox import sandbox_available

    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})

    add("python", sys.version_info >= (3, 12), sys.version.split()[0])
    add("venv", sys.prefix != sys.base_prefix, sys.prefix)
    try:
        cfg = load_config()
        add("config", True, f"net mode {cfg.net_mode}, proxy {'set' if cfg.proxy else 'none'}")
    except Exception as e:  # noqa: BLE001 - report, don't crash
        add("config", False, type(e).__name__)
        cfg = None
    root = cases_root(cfg)
    if root.exists():
        mode = root.stat().st_mode & 0o777
        add("cases_dir", mode & 0o077 == 0, f"{root} mode {mode:o}")
    else:
        add("cases_dir", True, f"{root} (not created yet)")
    add("sandbox", sandbox_available(), shutil.which("bwrap") or "bwrap missing")
    try:
        from .. import catalog
        data = catalog.load()  # type: ignore[attr-defined]
        add("catalog", True, f"{len(data.get('items', []))} items")
    except Exception as e:  # noqa: BLE001
        add("catalog", False, f"{type(e).__name__}")
    problem = interrupted_update()
    add("update", not problem, problem or "no interrupted update")
    return checks


def _with_result(selftest: Path, detail: str) -> int:
    """The JSON object of the self-test with one more failure in it."""
    argv = [str(selftest), "--json"]      # fixed, no shell
    done = subprocess.run(argv, check=False, capture_output=True)  # nosec B603
    try:
        data = json.loads(done.stdout)
        data["results"].append({"status": "FAIL", "id": UPDATE_CHECK, "detail": detail})
        data |= {"status": "FAIL", "fail": data["fail"] + 1, "total": data["total"] + 1}
        print(json.dumps(data, ensure_ascii=True))
    except (ValueError, KeyError, TypeError, AttributeError):
        sys.stdout.write(done.stdout.decode("utf-8", "replace"))
        print(f"osint: {detail}", file=sys.stderr)
    return done.returncode or 1


def cmd_doctor(as_json: bool) -> int:
    selftest = LIBEXEC / "selftest" / "run-all"
    if selftest.is_file() and os.access(selftest, os.X_OK):
        if problem := interrupted_update():
            if as_json:
                return _with_result(selftest, problem)
            print(f"FAIL {UPDATE_CHECK} {problem}", flush=True)
            return _run([str(selftest)]) or 1
        return _run([str(selftest), *(["--json"] if as_json else [])])
    checks = _builtin_checks()
    for c in checks:
        if as_json:
            print(json.dumps(c, ensure_ascii=True))
        else:
            print(sanitize(f"[{'ok' if c['ok'] else 'FAIL':>4}] {c['check']}: {c['detail']}"))
    return EXIT_OK if all(c["ok"] for c in checks) else EXIT_PARTIAL


def cmd_ai_setup(provider: str) -> int:
    try:
        from ..ai.setup import main as ai_main  # type: ignore[import-not-found]
    except ImportError:
        print("osint: AI setup is not available (osint_os.ai.setup missing)", file=sys.stderr)
        return EXIT_NOT_FOUND
    rc = ai_main([provider])
    return int(rc or 0)


def cmd_studio() -> int:
    if not (STUDIO.is_file() and os.access(STUDIO, os.X_OK)):
        print(f"osint: {STUDIO} not installed", file=sys.stderr)
        return EXIT_NOT_FOUND
    os.execv(str(STUDIO), [str(STUDIO)])  # nosec B606 - fixed path, no shell
    return EXIT_OK  # pragma: no cover
