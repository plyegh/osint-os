#!/usr/bin/env python3
"""The Python libraries of the app that change between two releases (role 9; run by build-update.sh).

libraries.py changed <old osint-os.txt> <new osint-os.txt> <out dir>
    writes libraries.req (the new and changed pins, with their hashes, as in the lock) and
    libraries.gone (names that the new lock no longer has)
libraries.py check <requirements> <wheels dir>
    every wheel is a pinned file, and every pin has a wheel for both processors and the
    Python version of the image
"""

from __future__ import annotations

import hashlib
import re
import runpy
import sys
from pathlib import Path

parse_lock = runpy.run_path(str(Path(__file__).resolve().parent.parent / "check-tools-lock.py"))["parse_lock"]
PROCESSORS = ("x86_64", "aarch64")
PYTHON = 14  # the image has Python 3.14; stage-payload.sh fetches wheels for the same one


def changed(old: Path, new: Path, out: Path) -> None:
    before, after = parse_lock(old), parse_lock(new)
    lines = []
    for name, (version, hashes) in after.items():
        if before.get(name) != (version, hashes):
            lines += [f"{name}=={version} \\", *(f"    --hash=sha256:{h} \\" for h in sorted(hashes))]
            lines[-1] = lines[-1].removesuffix(" \\")
    (out / "libraries.req").write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    (out / "libraries.gone").write_text("".join(f"{n}\n" for n in before if n not in after), encoding="utf-8")


def fits(tags: str, processor: str) -> bool:
    """tags: "cp314-cp314-manylinux_2_17_x86_64.manylinux2014_x86_64", as in the name of a wheel."""
    python, abi, platform = tags.split("-")
    if platform != "any" and not any(
        p.startswith("manylinux") and p.endswith(f"_{processor}") for p in platform.split(".")
    ):
        return False
    if abi == "none":
        return any(p in ("py3", f"py3{PYTHON}", f"cp3{PYTHON}") for p in python.split("."))
    if abi == "abi3":
        return any((m := re.fullmatch(r"cp3(\d+)", p)) and int(m[1]) <= PYTHON for p in python.split("."))
    return python == abi == f"cp3{PYTHON}"


def check(requirements: Path, wheels: Path) -> None:
    pins = parse_lock(requirements)
    have: dict[str, list[str]] = {name: [] for name in pins}
    for path in sorted(wheels.iterdir()):
        m = re.fullmatch(r"([A-Za-z0-9_.]+)-([^-]+)(?:-\d[^-]*)?-([^-]+-[^-]+-[^-]+)\.whl", path.name)
        name = re.sub(r"[-_.]+", "-", m[1]).lower() if m else ""
        version, hashes = pins.get(name, ("", set()))
        if not m or hashlib.sha256(path.read_bytes()).hexdigest() not in hashes or m[2] != version:
            raise SystemExit(f"{path.name} is not a pinned file")
        have[name].append(m[3])
    if missing := [
        f"{n} for {p}" for n, tags in have.items() for p in PROCESSORS if not any(fits(t, p) for t in tags)
    ]:
        raise SystemExit(f"no wheel of {', '.join(missing)}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["changed"] and len(sys.argv) == 5:
        changed(*map(Path, sys.argv[2:]))
    elif sys.argv[1:2] == ["check"] and len(sys.argv) == 4:
        check(*map(Path, sys.argv[2:]))
    else:
        sys.exit(__doc__)
