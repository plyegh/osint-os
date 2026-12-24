#!/usr/bin/env python3
"""Make src/map/world.json, the outlines of the Map page, from Natural Earth 1:110m (dev only, not shipped).

    python3 -I gui/scripts/make_world.py DIR    # DIR holds the two files, or they are fetched into it

Source: https://github.com/nvkelso/natural-earth-vector at tag v5.1.2 (COMMIT), public domain
(LICENSE.md there, SHA-256 2631b5b39b6d1acc56de75235109b5af2dbb4b0ac5a127b6f06185977247fd4b).
The picture is plain equirectangular: x = longitude + 180, y = 90 - latitude, in hundredths of a
degree, as relative SVG path data. Nothing is smoothed, added or left out.
"""
from __future__ import annotations

import hashlib
import json
import sys
import urllib.request
from pathlib import Path

COMMIT = "f1890d9f152c896d250a77557a5751a93d494776"
URL = f"https://raw.githubusercontent.com/nvkelso/natural-earth-vector/{COMMIT}/geojson/"
FILES = {
    "ne_110m_land.geojson": "9e0729ee253ca7d7a5c4ae9395fb1902264c5377c52e224d13dd85010e2835d9",
    "ne_110m_admin_0_boundary_lines_land.geojson":
        "d42479fd79552cca4eec7f85fcdca717a790d29ff06be7676f1af0568c6d3f7c",
}
OUT = Path(__file__).resolve().parents[1] / "src" / "map" / "world.json"
SETTLED = "International boundary (verify)"     # every other class is drawn dashed


def load(folder: Path, name: str) -> list[dict]:
    path = folder / name
    if not path.exists():
        with urllib.request.urlopen(URL + name, timeout=60) as r:  # nosec B310 - fixed https URL
            path.write_bytes(r.read(2_000_000))
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != FILES[name]:
        raise SystemExit(f"{path}: wrong SHA-256")
    return json.loads(data)["features"]


def path_data(line: list[list[float]], close: bool) -> str:
    pts: list[tuple[int, int]] = []
    for lon, lat in line:
        p = (round((lon + 180) * 100), round((90 - lat) * 100))
        if not pts or p != pts[-1]:
            pts.append(p)
    if close and pts[0] == pts[-1]:
        pts.pop()
    if len(pts) < 2:
        return ""
    steps = [f"{b[0] - a[0]} {b[1] - a[1]}" for a, b in zip(pts, pts[1:], strict=False)]
    return f"M{pts[0][0]} {pts[0][1]}l{' '.join(steps)}{'z' if close else ''}".replace(" -", "-")


def main() -> None:
    folder = Path(sys.argv[1])
    land = "".join(path_data(ring, True) for f in load(folder, "ne_110m_land.geojson")
                   for ring in f["geometry"]["coordinates"])
    lines = {"borders": "", "disputed": ""}
    for f in load(folder, "ne_110m_admin_0_boundary_lines_land.geojson"):
        g = f["geometry"]
        kind = {k.lower(): v for k, v in f["properties"].items()}["featurecla"]
        for line in g["coordinates"] if g["type"] == "MultiLineString" else [g["coordinates"]]:
            lines["borders" if kind == SETTLED else "disputed"] += path_data(line, False)
    source = f"Natural Earth 1:110m, public domain, natural-earth-vector {COMMIT}"
    out = {"source": source, "land": land, **lines}
    OUT.write_text(json.dumps(out, separators=(",", ":")) + "\n", encoding="ascii")
    data = OUT.read_bytes()
    print(f"{OUT}: {len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}")


if __name__ == "__main__":
    main()
