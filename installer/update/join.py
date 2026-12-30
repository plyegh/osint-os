#!/usr/bin/env python3
"""One migration out of those of several releases (role 9, for installer/build-update.sh).

    join.py <migrations> <from-version> <to-version> <out-dir>

Writes migrate.sh, remove.txt and debs.txt for an update from <from-version> to <to-version> into <out-dir>,
each only if a release after <from-version> has it. apply.sh, and the way back from its backup, know one
migrate.sh only; so several become one file, every script as a function in a process of its own.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){2}")
LINE = re.compile(r"(remove|orphan|unused|keep|frees) ([a-z0-9][a-z0-9.+-]+)")


def key(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in version.split("."))


def steps(migrations: Path, old: str, new: str) -> list[Path]:
    found = [d for d in migrations.iterdir() if d.is_dir() and VERSION.fullmatch(d.name)]
    return sorted((d for d in found if key(old) < key(d.name) <= key(new)), key=lambda d: key(d.name))


def scripts(dirs: list[Path]) -> str:
    files = [d / "migrate.sh" for d in dirs if (d / "migrate.sh").is_file()]
    if len(files) < 2:
        return files[0].read_text(encoding="utf-8") if files else ""
    names = ["step_" + f.parent.name.replace(".", "_") for f in files]
    versions = ", ".join(f.parent.name for f in files)
    out = [f"#!/bin/bash\n# The migrations of {versions}, joined by installer/update/join.py.\n",
           "set -euo pipefail\n"]
    for name, f in zip(names, files, strict=True):
        text = f.read_text(encoding="utf-8")
        if not text.endswith("\n"):
            raise SystemExit(f"{f}: no line break at the end")
        out.append(f"{name}() (\n{text})\n")
    # the whole file is read before the first step runs: "user" gets it on stdin, and a command could read it.
    # No "||" after a step: that would turn off its "set -e"
    out.append("main() {\n\tlocal rc=0\n\tif [ \"${1:-}\" = undo ]; then\n\t\tset +e\n")
    out += [f"\t\t{name} \"$@\"\n\t\t[ $? -eq 0 ] || rc=1\n" for name in reversed(names)]
    out.append("\t\treturn \"$rc\"\n\tfi\n")
    out += [f"\t{name} \"$@\"\n" for name in names]
    out.append("}\nmain \"$@\"; exit\n")
    return "".join(out)


def removals(dirs: list[Path]) -> str:
    said: dict[tuple[bool, str], str] = {}
    for d in dirs:
        f = d / "remove.txt"
        for line in f.read_text(encoding="utf-8").splitlines() if f.is_file() else ():
            if line.startswith("#"):
                continue
            m = LINE.fullmatch(line)
            if not m:
                raise SystemExit(f"{f}: bad line: {line}")
            said[m[1] == "frees", m[2]] = line       # the newer release counts
    return "".join(f"{line}\n" for line in said.values())


def main(argv: list[str]) -> None:
    if len(argv) != 4 or not all(VERSION.fullmatch(v) for v in argv[1:3]) or key(argv[1]) >= key(argv[2]):
        raise SystemExit(__doc__)
    dirs, out = steps(Path(argv[0]), argv[1], argv[2]), Path(argv[3])
    if text := scripts(dirs):
        (out / "migrate.sh").write_text(text, encoding="utf-8")
        (out / "migrate.sh").chmod(0o755)
    if any((d / "remove.txt").is_file() for d in dirs):
        (out / "remove.txt").write_text(removals(dirs), encoding="utf-8")
    debs = [d / "debs.txt" for d in dirs if (d / "debs.txt").is_file()]
    if debs:
        (out / "debs.txt").write_text("".join(f.read_text(encoding="utf-8") for f in debs), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1:])
