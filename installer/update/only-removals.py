#!/usr/bin/env python3
"""May an installed system take the new tool locks without a download? (role 9; run by build-update.sh)

    only-removals.py <old installer dir> <new installer dir>

Yes, when every changed lock of a tool only lost packages (apply.sh uninstalls those) and no field of
tools.lock.json that says what to install, and how, is different. Prints the names of the changed locks.
A tool that is new and part of the image is fine too: the bundle brings its wheels. Printed as "+name".
Anything else needs a new ISO: exit 1 with the reason.
"""
from __future__ import annotations

import json
import runpy
import sys
from pathlib import Path

parse_lock = runpy.run_path(str(Path(__file__).resolve().parent.parent / "check-tools-lock.py"))["parse_lock"]
# what a changed entry may differ in: texts, and which missing packages are accepted
FREE = {"omitted", "overrides", "security_notes", "reviewed", "provenance", "license", "catalog_id",
        "passive"}


def tools(root: Path) -> dict[str, dict]:
    data = json.loads((root / "tools.lock.json").read_text(encoding="utf-8"))
    return {t["name"]: {k: v for k, v in t.items() if k not in FREE} for t in data["tools"]}


def changed_locks(old: Path, new: Path) -> list[str]:
    before, after = tools(old), tools(new)
    added = [n for n, t in after.items() if n not in before and t["kind"] == "python"
             and t["status"] == "available" and t.get("preinstalled")]
    after = {n: t for n, t in after.items() if n not in added}
    if before != after:
        names = sorted(n for n in before.keys() | after.keys() if before.get(n) != after.get(n))
        raise SystemExit(f"tools.lock.json installs something else: {', '.join(names)}")
    out = []
    for name, t in after.items():
        if t["kind"] != "python" or t["status"] != "available":
            continue
        a, b = (parse_lock(root / "locks" / f"{name}.txt") for root in (old, new))
        if more := sorted(p for p, pin in b.items() if a.get(p) != pin):
            raise SystemExit(f"the lock of {name} has new or other packages: {', '.join(more)}")
        if a != b:
            out.append(name)
    return out + [f"+{n}" for n in added]


if __name__ == "__main__":
    print("\n".join(changed_locks(Path(sys.argv[1]), Path(sys.argv[2]))))
