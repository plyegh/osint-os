#!/usr/bin/env python3
"""Which launcher shims an image has (role 9; used by stage-payload.sh, verify-payload.sh, build-update.sh).

    tool-shims.py <source tree>     lines "<file name in /usr/lib/osint-os/tool-shims> <path in the tree>"

A shim is installer/shims/<tool>.py, or a program of ours that stays beside the module that runs it
(tools.lock.json "shim": tools/osint_os/modules/...). It is copied from there, so that there is one source.
"""
from __future__ import annotations

import json
import runpy
import sys
from pathlib import Path

RULES = runpy.run_path(str(Path(__file__).resolve().parent / "check-tools-lock.py"))


def shims(tree: Path) -> dict[str, str]:
    out = {}
    for t in json.loads((tree / "installer/tools.lock.json").read_text(encoding="utf-8"))["tools"]:
        if not t.get("shim"):
            continue
        name, path = t["name"], t["shim"]
        if not RULES["NAME_RE"].fullmatch(name) or not RULES["SHIM_RE"].fullmatch(path):
            raise SystemExit(f"tool-shims: bad name or path for {name!r}")
        if not (tree / path).is_file() or (tree / path).is_symlink():
            raise SystemExit(f"tool-shims: {path} missing")
        out[f"{name}.py"] = path
    return out


if __name__ == "__main__":
    for file, source in shims(Path(sys.argv[1])).items():
        print(file, source)
