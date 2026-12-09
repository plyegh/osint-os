#!/usr/bin/env python3
"""Validate installer/tools.lock.json against the hash locks (role 9; run in CI).

Checks: schema, tool-name syntax (same regex as the CLI and install-tool), no "latest",
available python tools have a lock file that pins exactly ``<name>==<version>`` with hashes,
``wheel_sha256`` is one of the pinned hashes, every lock line is hash-pinned, shims exist.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
EP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s\\]+)")


def parse_lock(path: Path) -> dict[str, tuple[str, set[str]]]:
    pins: dict[str, tuple[str, set[str]]] = {}
    current: str | None = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = REQ_RE.match(line)
        if m:
            current = m.group(1).lower().replace("_", "-").replace(".", "-")
            pins[current] = (m.group(2), set())
            if not line.endswith("\\"):
                raise SystemExit(f"{path}: {current} has no hashes")
            continue
        if line.startswith("--hash=sha256:") and current:
            pins[current][1].add(line.split(":", 1)[1].rstrip(" \\"))
            continue
        raise SystemExit(f"{path}: unexpected line {line!r}")
    for name, (_, hashes) in pins.items():
        if not hashes:
            raise SystemExit(f"{path}: {name} is not hash-pinned")
    return pins


def main() -> int:
    errors: list[str] = []
    data = json.loads((ROOT / "installer" / "tools.lock.json").read_text(encoding="utf-8"))
    if data.get("schema") != 1 or not isinstance(data.get("tools"), list):
        raise SystemExit("tools.lock.json: bad schema")
    if "latest" in json.dumps(data).lower().replace("latest_version", ""):
        errors.append("the word 'latest' appears in tools.lock.json")
    seen: set[str] = set()
    for t in data["tools"]:
        name = t.get("name", "")
        if not NAME_RE.fullmatch(name) or name in seen:
            errors.append(f"bad or duplicate tool name {name!r}")
            continue
        seen.add(name)
        for ep in t.get("entrypoints", []):
            if not EP_RE.fullmatch(ep):
                errors.append(f"{name}: bad entrypoint {ep!r}")
        if t.get("status") not in ("available", "planned"):
            errors.append(f"{name}: status must be available|planned")
        if t.get("kind") not in ("python", "binary"):
            errors.append(f"{name}: kind must be python|binary")
        if not t.get("reviewed"):
            errors.append(f"{name}: missing 'reviewed'")
        if t.get("status") != "available":
            if t.get("preinstalled"):
                errors.append(f"{name}: planned tool cannot be preinstalled")
            continue
        if t.get("kind") != "python" or t.get("source") != "pypi":
            errors.append(f"{name}: only pypi python tools are installable in this release")
            continue
        req = ROOT / str(t.get("requirements"))
        if req.name != f"{name}.txt" or not req.is_file():
            errors.append(f"{name}: requirements must be installer/locks/{name}.txt")
            continue
        pins = parse_lock(req)
        key = name.lower().replace("_", "-").replace(".", "-")
        if key not in pins or pins[key][0] != t.get("version"):
            errors.append(f"{name}: lock pins {pins.get(key, ('-',))[0]}, tools.lock says {t.get('version')}")
        elif t.get("wheel_sha256") not in pins[key][1]:
            errors.append(f"{name}: wheel_sha256 is not among the pinned hashes")
        shim = t.get("shim")
        if shim and not (ROOT / shim).is_file():
            errors.append(f"{name}: shim {shim} missing")
        if shim and Path(shim).name != f"{name}.py":
            errors.append(f"{name}: shim must be installer/shims/{name}.py")
    for lock in sorted((ROOT / "installer" / "locks").glob("*.txt")):
        parse_lock(lock)
    for shim in sorted((ROOT / "installer" / "shims").glob("*.py")):
        if shim.stem not in seen:
            errors.append(f"shim {shim.name} has no tools.lock entry")
    for e in errors:
        print(f"check-tools-lock: {e}", file=sys.stderr)
    if not errors:
        print(f"check-tools-lock: ok ({len(seen)} tools, "
              f"{len(list((ROOT / 'installer' / 'locks').glob('*.txt')))} locks)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
