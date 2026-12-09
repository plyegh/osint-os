#!/usr/bin/env python3
"""Contact sheet of the entity/level icons in their token colours (design review aid).

Needs rsvg-convert (librsvg2-bin) and Pillow. Output: design/previews/icons.png (not shipped).
"""
from __future__ import annotations

import json
import pathlib
import subprocess  # nosec B404 - fixed argv, in-repo files only
import tempfile

from PIL import Image, ImageDraw, ImageFont

ROOT = pathlib.Path(__file__).resolve().parents[2]
BR = ROOT / "os/overlay/includes.chroot/usr/share/osint-os/branding"
TOK = json.loads((ROOT / "docs/design/tokens.json").read_text(encoding="utf-8"))["color"]
OUT = ROOT / "design/previews/icons.png"


def raster(svg: pathlib.Path, color: str, size: int, tmp: pathlib.Path) -> Image.Image:
    src = tmp / f"{svg.stem}.svg"
    src.write_text(svg.read_text(encoding="utf-8").replace("currentColor", color), encoding="utf-8")
    png = tmp / f"{svg.stem}-{size}.png"
    subprocess.run(["rsvg-convert", "-w", str(size), "-h", str(size), "-o", str(png), str(src)], check=True)  # nosec B603 B607
    return Image.open(png).convert("RGBA")


def main() -> None:
    items = [(p, TOK["entity"][p.stem]) for p in sorted((BR / "entities").glob("*.svg"))]
    items += [(p, TOK["level"][p.stem]) for p in sorted((BR / "levels").glob("*.svg"))]
    cols, cell = 6, 150
    rows = -(-len(items) // cols)
    sheet = Image.new("RGBA", (cols * cell, rows * 110), TOK["bg"]["canvas"])
    d = ImageDraw.Draw(sheet)
    try:
        font = ImageFont.truetype("/usr/share/fonts/opentype/inter/Inter-Regular.otf", 13)
    except OSError:
        font = ImageFont.load_default()
    with tempfile.TemporaryDirectory() as t:
        tmp = pathlib.Path(t)
        for i, (svg, col) in enumerate(items):
            x, y = (i % cols) * cell + 12, (i // cols) * 110 + 12
            for j, s in enumerate((16, 24, 48)):
                im = raster(svg, col, s, tmp)
                sheet.alpha_composite(im, (x + [0, 22, 52][j], y + 48 - s))
            d.text((x, y + 62), svg.stem, fill=TOK["text"]["secondary"], font=font)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    sheet.save(OUT)
    print(f"wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
