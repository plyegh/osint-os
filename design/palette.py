#!/usr/bin/env python3
"""Derive the 21 entity-type colours in docs/design/tokens.json (reproducible, no deps).

Method
1. Candidates: an OKLCH grid (L 0.68-0.89, C 0.06-0.14 — calm, no neon — every 8 deg of hue)
   inside sRGB, each with >= 4.5:1 contrast on the graph canvas (so it also works as label text)
   and >= 3:1 on the top surface, and not too close to the brand accent (the accent means
   "selected / primary action" and must stay unambiguous).
2. Greedy max-min: starting from a mid blue for "domain", repeatedly add the candidate whose
   minimum distance to the chosen colours is largest. The distance of a pair is the *minimum*
   OKLab distance over normal vision and simulated protanopia, deuteranopia and tritanopia
   (Machado, Oliveira & Fernandes 2009, severity 1.0) — so it optimises for the worst viewer.
3. Assignment: every type has a preferred hue (infra = blues/cyans, identity = warm,
   artefacts = violets/greens); colours are matched to types greedily by hue distance.
   Types in ADDED came later: they share out the colours the first 19 left, so no colour a
   user already knows changes its meaning.

21 categories cannot all be told apart by colour alone under every CVD, so the UI ALWAYS pairs
the colour with the type icon (branding/entities/<type>.svg) and a text label (see ux.md).

Usage: python3 design/palette.py     (prints the "entity" object for tokens.json; ~15 s)
"""
from __future__ import annotations

import itertools
import json

from colorlib import contrast, ok_distance, oklch_to_hex, simulate

CANVAS = "#0B0F14"
SURFACE_TOP = "#1F2935"
ACCENT = "#2FD3BE"
VISIONS = ("normal", "protan", "deutan", "tritan")

PREFERRED_HUE = {
    "domain": 248, "url": 272, "ip": 208, "netblock": 184, "asn": 240,
    "certificate": 136, "technology": 112, "keyword": 96,
    "email": 32, "username": 24, "account": 48, "person": 88, "organization": 336,
    "phone": 312,
    "file": 296, "image": 152, "hash": 248, "geo": 176, "crypto_address": 88,
    "aircraft": 232, "vessel": 200,
}
ADDED = ("aircraft", "vessel")


def pair_distance(a: str, b: str) -> float:
    return min(ok_distance(simulate(a, v), simulate(b, v)) for v in VISIONS)


def candidates() -> list[tuple[str, int]]:
    out = []
    for L in [x / 100 for x in range(68, 91, 3)]:
        for c in (0.06, 0.09, 0.12, 0.14):
            for H in range(0, 360, 8):
                h = oklch_to_hex(L, c, H)
                if (h and contrast(h, CANVAS) >= 4.5 and contrast(h, SURFACE_TOP) >= 3.0
                        and pair_distance(h, ACCENT) >= 0.05):
                    out.append((h, H))
    return out


def main() -> None:
    cands = candidates()
    seed = oklch_to_hex(0.71, 0.12, 248)
    chosen = [(seed, 248)]
    while len(chosen) < len(PREFERRED_HUE):
        chosen.append(max(cands, key=lambda c: min(pair_distance(c[0], d[0]) for d in chosen)))
    result: dict[str, str] = {}
    first = len(PREFERRED_HUE) - len(ADDED)
    for types, free in ((PREFERRED_HUE.keys() - ADDED, chosen[:first]), (ADDED, chosen[first:])):
        ranked = sorted((min(abs(h - PREFERRED_HUE[t]), 360 - abs(h - PREFERRED_HUE[t])), t, (hx, h))
                        for t in types for hx, h in free)
        for _, t, c in ranked:
            if t not in result and c in free:
                result[t] = c[0]
                free.remove(c)
    d, a, b = min((pair_distance(result[x], result[y]), x, y)
                  for x, y in itertools.combinations(result, 2))
    print(json.dumps({t: result[t] for t in PREFERRED_HUE}, indent=2))
    print(f"# worst pair over normal/protan/deutan/tritan: {a} vs {b}, OKLab distance {d:.3f}")


if __name__ == "__main__":
    main()
