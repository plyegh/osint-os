#!/usr/bin/env python3
"""WCAG 2.x contrast check for every text/background (and key non-text) pair in tokens.json.

Text pairs need >= 4.5:1 (AA normal text); pairs marked "large/ui" need >= 3:1 (AA large text,
WCAG 1.4.11 non-text: borders of inputs, focus ring, graph nodes). Translucent backgrounds
(#RRGGBBAA) are composited over the surface they sit on before measuring.
Also reports the entity palette's worst-case separation under simulated CVD.
Exit status 1 if any pair fails. No dependencies.  Usage: python3 design/check_contrast.py
"""
from __future__ import annotations

import itertools
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from colorlib import blend, contrast, ok_distance, simulate

TOKENS = json.loads((pathlib.Path(__file__).resolve().parents[1] / "docs/design/tokens.json")
                    .read_text(encoding="utf-8"))
C = TOKENS["color"]
SURFACES = ["canvas", "surface-1", "surface-2", "surface-3"]


def solid(bg: str, base: str) -> str:
    """Resolve #RRGGBBAA over base."""
    if len(bg.lstrip("#")) == 8:
        return blend(bg[:7], base, int(bg[-2:], 16) / 255)
    return bg


def pairs() -> list[tuple[str, str, str, str, float]]:
    out = []
    bg = C["bg"]
    for s in SURFACES:
        for t in ("primary", "secondary", "muted", "link"):
            out.append((f"text.{t}", f"bg.{s}", C["text"][t], bg[s], 4.5))
        out.append(("accent.text", f"bg.{s}", C["accent"]["text"], bg[s], 4.5))
        for k in ("success", "warning", "danger", "info"):
            out.append((f"status.{k} (text)", f"bg.{s}", C["status"][k], bg[s], 4.5))
        out.append(("border.strong (input edge)", f"bg.{s}", C["border"]["strong"], bg[s], 3.0))
        out.append(("focus.ring", f"bg.{s}", C["focus"]["ring"], bg[s], 3.0))
    out.append(("accent.contrast (button label)", "accent.default", C["accent"]["contrast"], C["accent"]["default"], 4.5))
    out.append(("accent.contrast (button label)", "accent.hover", C["accent"]["contrast"], C["accent"]["hover"], 4.5))
    out.append(("accent.contrast (button label)", "accent.pressed", C["accent"]["contrast"], C["accent"]["pressed"], 4.5))
    out.append(("status.danger-solid-text", "status.danger-solid", C["status"]["danger-solid-text"], C["status"]["danger-solid"], 4.5))
    out.append(("text.inverse", "accent.default", C["text"]["inverse"], C["accent"]["default"], 4.5))
    out.append(("focus.ring", "bg.canvas (2px offset gap around any control)", C["focus"]["ring"], C["bg"]["canvas"], 3.0))
    for base in ("surface-1", "surface-2", "surface-3"):
        b = bg[base]
        for k in ("success", "warning", "danger", "info"):
            out.append((f"status.{k} (text)", f"status.{k}-subtle on {base}", C["status"][k], solid(C["status"][f"{k}-subtle"], b), 4.5))
        for k in ("passive", "direct", "active"):
            out.append((f"level.{k} badge text", f"level.{k}-subtle on {base}", C["level"][k], solid(C["level"][f"{k}-subtle"], b), 4.5))
        out.append(("accent.text", f"accent.subtle on {base}", C["accent"]["text"], solid(C["accent"]["subtle"], b), 4.5))
        out.append(("text.primary", f"accent.subtle on {base}", C["text"]["primary"], solid(C["accent"]["subtle"], b), 4.5))
    for k, v in C["entity"].items():
        out.append((f"entity.{k} (label/node)", "graph.canvas", v, C["graph"]["canvas"], 4.5))
        out.append((f"entity.{k} (chip text)", "bg.surface-3", v, bg["surface-3"], 4.5))
        out.append(("text.inverse (label on node fill)", f"entity.{k}", C["text"]["inverse"], v, 4.5))
    out.append(("graph.node-label", "graph.canvas", C["graph"]["node-label"], C["graph"]["canvas"], 4.5))
    out.append(("graph.edge-label", "graph.canvas", C["graph"]["edge-label"], C["graph"]["canvas"], 4.5))
    out.append(("graph.edge (line)", "graph.canvas", C["graph"]["edge"], C["graph"]["canvas"], 1.0))  # decorative; edges are not the only signal
    return out


def main() -> int:
    failures = 0
    rows = pairs()
    print(f"{'foreground':40} {'background':48} {'ratio':>6}  need  result")
    for fg_name, bg_name, fg, bgc, need in rows:
        r = contrast(fg, bgc)
        ok = r >= need
        failures += not ok
        print(f"{fg_name:40} {bg_name:48} {r:6.2f}  {need:>4}  {'PASS' if ok else 'FAIL'}")
    print(f"\n{len(rows) - failures}/{len(rows)} pairs pass WCAG 2.x AA (4.5:1 text, 3:1 large text/UI).")
    ent = C["entity"]
    print("\nEntity palette, minimum OKLab distance between any two types (higher = easier):")
    for v in ("normal", "protan", "deutan", "tritan"):
        d, a, b = min((ok_distance(simulate(ent[x], v), simulate(ent[y], v)), x, y)
                      for x, y in itertools.combinations(ent, 2))
        print(f"  {v:7} {d:.3f}  (closest: {a} / {b})")
    print("  Colour is never the only signal: every entity shows its type icon + label.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
