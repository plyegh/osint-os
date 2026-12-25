#!/usr/bin/env python3
"""Validate installer/tools.lock.json against the hash locks (role 9; run in CI).

Checks: schema, tool-name syntax (same regex as the CLI and install-tool), no "latest",
available python tools have a lock file that pins exactly ``<name>==<version>`` with hashes
("package": the name on PyPI, where the tool is a program of ours around a library),
``wheel_sha256`` is one of the pinned hashes, every lock line is hash-pinned, shims exist, ``omitted`` is what
the resolver leaves out.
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


URL_RE = re.compile(r"^https://[A-Za-z0-9][A-Za-z0-9.-]{0,252}(:[0-9]{1,5})?/[A-Za-z0-9._~%/+-]{1,1024}$")
_SEG = r"[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}"
BIN_DIR_RE = re.compile(rf"^(\.|{_SEG}(/{_SEG}){{0,7}})$")
# a shim is a patch for somebody else's program, or our own program, which stays with its module (one source)
SHIM_RE = re.compile(r"^(installer/shims|tools/osint_os/modules/[a-z]+)/[a-z0-9_][a-z0-9_.-]*\.py$")
ARCHIVES = ("tar.gz", "tar.xz", "tar", "zip", "raw")


def check_binary(name: str, t: dict) -> list[str]:
    """Same rules as install-tool's lock_field for kind=binary (keep in sync)."""
    errs = []
    url = t.get("url")
    if t.get("source") != "github-release":
        errs.append(f"{name}: binary tools must have source github-release")
    if not isinstance(url, str) or not URL_RE.fullmatch(url) or "/../" in url + "/" or "/./" in url + "/":
        errs.append(f"{name}: url must be a plain https URL (no query, credentials or '..')")
    if not isinstance(t.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", t["sha256"]):
        errs.append(f"{name}: sha256 must be 64 lowercase hex")
    size = t.get("size")
    if not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= 1024**3:
        errs.append(f"{name}: size must be an integer byte count (<= 1 GiB)")
    if t.get("archive") not in ARCHIVES:
        errs.append(f"{name}: archive must be one of {', '.join(ARCHIVES)}")
    if not BIN_DIR_RE.fullmatch(str(t.get("bin_dir", "."))):
        errs.append(f"{name}: bin_dir must be a relative path without '..'")
    if t.get("archive") == "raw" and len(t.get("entrypoints", [])) != 1:
        errs.append(f"{name}: archive=raw needs exactly one entrypoint")
    if not t.get("version"):
        errs.append(f"{name}: version missing")
    if t.get("shim"):
        errs.append(f"{name}: shims are for python tools only")
    return errs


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
        if t.get("kind") == "binary":
            errors.extend(check_binary(name, t))
            continue
        if t.get("source") != "pypi":
            errors.append(f"{name}: python tools must come from pypi")
            continue
        req = ROOT / str(t.get("requirements"))
        if req.name != f"{name}.txt" or not req.is_file():
            errors.append(f"{name}: requirements must be installer/locks/{name}.txt")
            continue
        pins = parse_lock(req)
        key = str(t.get("package") or name).lower().replace("_", "-").replace(".", "-")
        if key not in pins or pins[key][0] != t.get("version"):
            errors.append(f"{name}: lock pins {pins.get(key, ('-',))[0]}, tools.lock says {t.get('version')}")
        elif t.get("wheel_sha256") not in pins[key][1]:
            errors.append(f"{name}: wheel_sha256 is not among the pinned hashes")
        # packages left out on purpose: the resolver and install-tool must be told the same names
        left_out = ROOT / "installer" / "requirements" / f"{name}.excludes.txt"
        excluded = {x.strip() for x in left_out.read_text(encoding="utf-8").splitlines()
                    if x.strip() and not x.startswith("#")} if left_out.is_file() else set()
        if set(t.get("omitted", [])) != excluded:
            errors.append(f"{name}: 'omitted' and installer/requirements/{name}.excludes.txt differ")
        shim = t.get("shim")
        if shim and not (ROOT / shim).is_file():
            errors.append(f"{name}: shim {shim} missing")
        own = not str(shim).startswith("installer/shims/")
        if shim and (not SHIM_RE.fullmatch(shim) or (not own and Path(shim).name != f"{name}.py")):
            errors.append(f"{name}: shim must be installer/shims/{name}.py, or our program beside its module")
        if bool(t.get("package")) != bool(shim and own):
            errors.append(f"{name}: 'package' and a program of ours as 'shim' go together")
        if t.get("package") and t.get("entrypoints") != [name]:
            errors.append(f"{name}: the only entrypoint of our own program is {name}")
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
