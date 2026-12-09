#!/usr/bin/env python3
"""Assemble branding/logo.svg (mark + outlined wordmark) and lint every shipped SVG.

* The mark is taken verbatim from the hand-authored branding/logo-mark.svg (<g id="mark">).
* The wordmark outlines come from design/svg/wordmark.json (made by
  design/blender/wordmark_svg.py from Inter Display, SIL OFL 1.1).
* Lint: every SVG under branding/ must be small, have a viewBox, and contain no raster
  images, scripts, event handlers, external references or <foreignObject>.
Usage: python3 design/svg/build_svg.py [--check]
"""
from __future__ import annotations

import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET  # parses only our own files (trusted, in-repo)

ROOT = pathlib.Path(__file__).resolve().parents[2]
BR = ROOT / "os/overlay/includes.chroot/usr/share/osint-os/branding"
WORD = json.loads((ROOT / "design/svg/wordmark.json").read_text(encoding="utf-8"))
MAX_BYTES = 8192

# layout (64-unit tall canvas): cap height 24 -> em = 24 / 0.727 = 33
SCALE = 0.33
BASELINE = 44.0
X0 = 78.0
GAP = 9.0


def logo_svg() -> str:
    mark = re.search(r'<g id="mark">.*?</g>', (BR / "logo-mark.svg").read_text(encoding="utf-8"), re.DOTALL)
    assert mark, "logo-mark.svg must contain <g id=\"mark\">"
    w1, w2 = WORD["words"]
    x2 = X0 + w1["x_max"] * SCALE + GAP
    width = round(x2 + w2["x_max"] * SCALE + 4)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width * 2}" height="128" '
        f'viewBox="0 0 {width} 64"><title>OSINT OS</title>{mark.group(0)}'
        f'<path transform="translate({X0} {BASELINE}) scale({SCALE})" fill="#E8EDF3" '
        f'fill-rule="evenodd" d="{w1["d"]}"/>'
        f'<path transform="translate({x2:.2f} {BASELINE}) scale({SCALE})" fill="#2FD3BE" '
        f'fill-rule="evenodd" d="{w2["d"]}"/></svg>\n'
    )


FORBIDDEN = re.compile(r"<\s*(script|image|foreignObject|use)\b|\bon\w+\s*=|xlink:href|href\s*=|url\(\s*['\"]?(?!#)", re.IGNORECASE)


def lint(path: pathlib.Path) -> list[str]:
    data = path.read_text(encoding="utf-8")
    errs = []
    if len(data.encode()) > MAX_BYTES:
        errs.append(f"{len(data.encode())} bytes > {MAX_BYTES}")
    if FORBIDDEN.search(data):
        errs.append(f"forbidden construct: {FORBIDDEN.search(data).group(0)!r}")
    root = ET.fromstring(data)
    if "viewBox" not in root.attrib:
        errs.append("missing viewBox")
    return errs


def main() -> int:
    logo = logo_svg()
    dst = BR / "logo.svg"
    if "--check" in sys.argv:
        if dst.read_text(encoding="utf-8") != logo:
            print("logo.svg is STALE: run design/svg/build_svg.py")
            return 1
    else:
        dst.write_text(logo, encoding="utf-8")
        print(f"wrote {dst.relative_to(ROOT)} ({len(logo)} bytes)")
    bad = 0
    files = sorted(BR.rglob("*.svg"))
    for f in files:
        errs = lint(f)
        bad += bool(errs)
        for e in errs:
            print(f"FAIL {f.relative_to(BR)}: {e}")
    print(f"lint: {len(files) - bad}/{len(files)} SVGs clean")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
