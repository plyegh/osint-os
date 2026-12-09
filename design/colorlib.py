"""Small, dependency-free colour helpers shared by palette.py and check_contrast.py.

sRGB <-> linear <-> OKLab/OKLCH, WCAG 2.x relative luminance / contrast ratio, and
colour-vision-deficiency simulation (Machado, Oliveira & Fernandes 2009, severity 1.0).
"""
from __future__ import annotations

import math

Hex = str
RGB = tuple[float, float, float]


def hex_to_rgb(h: Hex) -> RGB:
    h = h.lstrip("#")
    if len(h) == 8:  # ignore alpha
        h = h[:6]
    return tuple(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))  # type: ignore[return-value]


def rgb_to_hex(c: RGB) -> Hex:
    return "#" + "".join(f"{round(min(1, max(0, v)) * 255):02X}" for v in c)


def to_linear(v: float) -> float:
    return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4


def from_linear(v: float) -> float:
    v = min(1.0, max(0.0, v))
    return 12.92 * v if v <= 0.0031308 else 1.055 * v ** (1 / 2.4) - 0.055


def luminance(c: RGB) -> float:
    r, g, b = (to_linear(v) for v in c)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a: Hex, b: Hex) -> float:
    la, lb = luminance(hex_to_rgb(a)), luminance(hex_to_rgb(b))
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def blend(fg: Hex, bg: Hex, alpha: float) -> Hex:
    """Composite fg over bg with alpha (sRGB space, like browsers do)."""
    f, b = hex_to_rgb(fg), hex_to_rgb(bg)
    return rgb_to_hex(tuple(alpha * x + (1 - alpha) * y for x, y in zip(f, b)))  # type: ignore[arg-type]


def linear_to_oklab(r: float, g: float, b: float) -> RGB:
    l_ = 0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b
    m_ = 0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b
    s_ = 0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b
    l_, m_, s_ = (math.copysign(abs(v) ** (1 / 3), v) for v in (l_, m_, s_))
    return (0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_,
            1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_,
            0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_)


def oklab_to_linear(L: float, a: float, b: float) -> RGB:
    l_ = (L + 0.3963377774 * a + 0.2158037573 * b) ** 3
    m_ = (L - 0.1055613458 * a - 0.0638541728 * b) ** 3
    s_ = (L - 0.0894841775 * a - 1.2914855480 * b) ** 3
    return (4.0767416621 * l_ - 3.3077115913 * m_ + 0.2309699292 * s_,
            -1.2684380046 * l_ + 2.6097574011 * m_ - 0.3413193965 * s_,
            -0.0041960863 * l_ - 0.7034186147 * m_ + 1.7076147010 * s_)


def oklch_to_hex(L: float, C: float, H: float) -> Hex | None:
    a, b = C * math.cos(math.radians(H)), C * math.sin(math.radians(H))
    lin = oklab_to_linear(L, a, b)
    if any(v < -1e-4 or v > 1 + 1e-4 for v in lin):
        return None  # out of sRGB gamut
    return rgb_to_hex(tuple(from_linear(v) for v in lin))  # type: ignore[arg-type]


def hex_to_oklab(h: Hex) -> RGB:
    return linear_to_oklab(*(to_linear(v) for v in hex_to_rgb(h)))


# Machado et al. 2009, severity 1.0, applied in linear RGB.
CVD = {
    "protan": ((0.152286, 1.052583, -0.204868), (0.114503, 0.786281, 0.099216), (-0.003882, -0.048116, 1.051998)),
    "deutan": ((0.367322, 0.860646, -0.227968), (0.280085, 0.672501, 0.047413), (-0.011820, 0.042940, 0.968881)),
    "tritan": ((1.255528, -0.076749, -0.178779), (-0.078411, 0.930809, 0.147602), (0.004733, 0.691367, 0.303900)),
}


def simulate(h: Hex, kind: str) -> Hex:
    if kind == "normal":
        return h
    lin = [to_linear(v) for v in hex_to_rgb(h)]
    m = CVD[kind]
    out = tuple(from_linear(sum(m[i][j] * lin[j] for j in range(3))) for i in range(3))
    return rgb_to_hex(out)  # type: ignore[arg-type]


def ok_distance(a: Hex, b: Hex) -> float:
    la, lb = hex_to_oklab(a), hex_to_oklab(b)
    return math.dist(la, lb)
