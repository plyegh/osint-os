#!/usr/bin/env python3
"""Licence texts for /usr/share/osint-os/LICENSES (role 9; run by stage-payload, verify-payload and
build-update).

    licences.py <tree> <wheels dir> <new out dir> <lock name>...

Writes our own licence, the notice of the catalog, the list of data from others, and python-<name>.txt for
every package of the given locks (installer/locks/<lock name>.txt): the licence files that its wheel brings.
A wheel without any needs installer/licences/<name>.txt, or this stops. Reads the wheels only, runs nothing
from them. The same wheels give the same bytes.
"""

from __future__ import annotations

import re
import runpy
import sys
import zipfile
from email.parser import Parser
from pathlib import Path

parse_lock = runpy.run_path(str(Path(__file__).resolve().parent / "check-tools-lock.py"))["parse_lock"]
IS_LICENCE = re.compile(r"(?i)(licen[cs]e|copying|copyright|notice|authors)[^/]*$")
MAX_TEXT = 1_000_000


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def text(wheel: zipfile.ZipFile, info: zipfile.ZipInfo) -> str:
    if info.file_size > MAX_TEXT:
        raise SystemExit(f"{wheel.filename}: {info.filename} is too large")
    lines = wheel.read(info).decode("utf-8", "replace").splitlines()
    return "\n".join(line.rstrip() for line in lines).strip("\n")


def of_wheel(path: Path, extra: Path) -> str:
    with zipfile.ZipFile(path) as wheel:
        infos = sorted((i for i in wheel.infolist() if not i.is_dir()), key=lambda i: i.filename)
        meta = [i for i in infos if re.fullmatch(r"[^/]+\.dist-info/METADATA", i.filename)]
        if len(meta) != 1:
            raise SystemExit(f"{path.name}: no METADATA")
        head = Parser().parsestr(text(wheel, meta[0]), headersonly=True)
        found: dict[str, str] = {}  # text -> file name: some wheels bring the same text twice
        for i in infos:
            if IS_LICENCE.search(i.filename) and not i.filename.endswith((".py", ".pyc", ".so")):
                found.setdefault(text(wheel, i), i.filename.rsplit("/", 1)[-1])
    found.pop("", None)
    if extra.is_file():
        found[extra.read_text(encoding="utf-8").strip("\n")] = "LICENSE"
    if not found:
        raise SystemExit(f"{path.name} has no licence text: put it into {extra}")
    said = head["License-Expression"] or (head["License"] or "").split("\n")[0][:80] or "see below"
    out = f"{head['Name']} {head['Version']}\nLicence: {said}\nhttps://pypi.org/project/{canonical(head['Name'])}/\n"
    return out + "".join(f"\n---- {name} ----\n\n{body}\n" for body, name in found.items())


def main(tree: Path, wheels: Path, out: Path, locks: list[str]) -> None:
    out.mkdir(parents=True)
    own = {
        "OSINT-OS-GPL-3.0-or-later.txt": "LICENSE",
        "cipher387-catalog-NOTICE.md": "data/catalog/NOTICE.md",
        "third-party-data.txt": "installer/licences/third-party-data.txt",
        "word-lists-bip39.txt": "tools/osint_os/modules/media/bip39/LICENSE",
    }
    for name, source in own.items():
        (out / name).write_bytes((tree / source).read_bytes())
    by_pin: dict[tuple[str, str], Path] = {}
    for path in sorted(wheels.glob("*.whl")):
        name, version = path.name.split("-")[:2]
        by_pin.setdefault((canonical(name), version), path)
    pins = {
        (name, version)
        for lock in locks
        for name, (version, _) in parse_lock(tree / "installer/locks" / f"{lock}.txt").items()
    }
    texts: dict[str, list[str]] = {}
    for name, version in sorted(pins):
        if (name, version) not in by_pin:
            raise SystemExit(f"no wheel of {name} {version} in {wheels}")
        texts.setdefault(name, []).append(
            of_wheel(by_pin[name, version], tree / "installer/licences" / f"{name}.txt")
        )
    for name, parts in texts.items():
        (out / f"python-{name}.txt").write_text("\n\n".join(parts), encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    main(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4:])
