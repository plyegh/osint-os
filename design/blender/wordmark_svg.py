"""Outline the "OSINT OS" wordmark (Inter Display, SIL OFL 1.1) into SVG path data.

Blender's font loader turns glyphs into Bézier curves; we write them out as SVG cubic paths so
logo.svg does not depend on fonts being installed. Output: design/svg/wordmark.json with one
path per word, in a coordinate system where the baseline is y=0 and 1 unit = 1/100 em.
Run: blender -b --factory-startup -P design/blender/wordmark_svg.py
"""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import bpy  # type: ignore[import-not-found]
import common as c

OUT = c.ROOT / "design/svg/wordmark.json"
WORDS = [("OSINT", "InterDisplay-SemiBold.otf"), ("OS", "InterDisplay-Light.otf")]
EM = 100.0


def fmt(v: float) -> str:
    s = f"{v:.2f}".rstrip("0").rstrip(".")
    return "0" if s in ("-0", "") else s


def outline(body: str, font_file: str) -> dict:
    bpy.ops.wm.read_factory_settings(use_empty=True)
    cu = bpy.data.curves.new("w", "FONT")
    cu.body = body
    cu.font = bpy.data.fonts.load(c.find_font(font_file))
    cu.size = 1.0
    cu.space_character = 1.04
    ob = bpy.data.objects.new("w", cu)
    bpy.context.scene.collection.objects.link(ob)
    bpy.context.view_layer.objects.active = ob
    ob.select_set(True)
    bpy.ops.object.convert(target="CURVE")
    d = []
    xs = []
    for sp in ob.data.splines:
        pts = sp.bezier_points
        if not pts:
            continue

        def P(v):
            xs.append(v.x * EM)
            return f"{fmt(v.x * EM)} {fmt(-v.y * EM)}"
        d.append(f"M{P(pts[0].co)}")
        n = len(pts)
        for i in range(n if sp.use_cyclic_u else n - 1):
            p0, p1 = pts[i], pts[(i + 1) % n]
            d.append(f"C{P(p0.handle_right)} {P(p1.handle_left)} {P(p1.co)}")
        d.append("Z")
    return {"text": body, "font": font_file, "d": "".join(d),
            "x_min": round(min(xs), 2), "x_max": round(max(xs), 2)}


OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps({"em": EM, "baseline": 0, "words": [outline(w, f) for w, f in WORDS]},
                          indent=1) + "\n", encoding="utf-8")
print(f"[osint-design] wrote {OUT}")
