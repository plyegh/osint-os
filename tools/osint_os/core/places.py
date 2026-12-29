"""The town that is nearest to a position, from a list in this system: nothing is asked of a service.

``data/places.bin`` holds the centres of about 145,000 towns, data of GeoNames (https://www.geonames.org/,
CC BY 4.0): the world as of April 2015, South Korea as of July 2026. tools/scripts/make_places.py makes it and
describes its form. A town here is a point, not an area, so the answer is "near", never "in".
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import zlib
from functools import lru_cache
from itertools import accumulate
from pathlib import Path
from typing import Any

FILE = Path(__file__).resolve().parents[1] / "data" / "places.bin"
SHA256 = "45f75b5d10ed3970e7bdb23e4fc475efe58ff3324e1645ad41dc64f74f8bafd8"      # of FILE, as recorded
WITHIN_KM = 50                  # a town farther away says nothing about a place
MAX_FILE, MAX_HEAD, MAX_BLOCK = 4_000_000, 1_000_000, 2_000_000        # bytes, the last two unpacked
_KM = 6371.0088 * math.pi / 180           # one degree of latitude
_DIRS = ("n", "ne", "e", "se", "s", "sw", "w", "nw")
_DIR_WORDS = {"n": ("north", "북"), "ne": ("north-east", "북동"), "e": ("east", "동"),
              "se": ("south-east", "남동"), "s": ("south", "남"), "sw": ("south-west", "남서"),
              "w": ("west", "서"), "nw": ("north-west", "북서")}
NOTE = ("From a list of town centres in this system (GeoNames; 2015, South Korea 2026). It knows no "
        "borders and no addresses: say near, not in.")

log = logging.getLogger(__name__)


def _unpack(data: bytes, limit: int) -> str:
    z = zlib.decompressobj()
    out = z.decompress(data, limit)
    if not z.eof:
        raise ValueError("a part is cut off or too large")
    return out.decode()


@lru_cache(maxsize=1)
def _head(path: Path) -> tuple[list[list[str]], list[tuple[int, int]]]:
    """The regions [country, name, Korean name], and where the block of each degree of latitude is."""
    with path.open("rb") as fh:
        data = fh.read(MAX_FILE + 1)
    if len(data) > MAX_FILE or hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("this is not the list that belongs to this version")
    size = int.from_bytes(data[4:8], "big")
    if data[:4] != b"OPL1" or size > MAX_HEAD:
        raise ValueError("not a list of places")
    head = json.loads(_unpack(data[8:8 + size], MAX_HEAD))
    sizes = head["bands"]
    if len(sizes) != 180:
        raise ValueError("not a list of places")
    return head["regions"], list(zip(accumulate(sizes, initial=8 + size), sizes, strict=False))


@lru_cache(maxsize=6)
def _band(path: Path, n: int) -> list[tuple[int, int, int, str]]:
    """(latitude, longitude, region, name) of the towns from the degree n - 90 to the next, in thousandths."""
    offset, size = _head(path)[1][n]
    if not size:
        return []
    with path.open("rb") as fh:
        fh.seek(offset)
        lats, steps, regions, names = (c.split("\n") for c in _unpack(fh.read(size), MAX_BLOCK).split("\f"))
    return list(zip(map(int, lats), accumulate(map(int, steps)), map(int, regions), names, strict=True))


def _towns(lat: float, lon: float) -> list[tuple[float, float, int, str]]:
    """(km, bearing from the town to the position, region, name) of every town within reach, nearest first."""
    reach = WITHIN_KM / _KM + 0.001
    low, high = (min(179, max(0, math.floor(lat + d) + 90)) for d in (-reach, reach))
    edge = min(90.0, abs(lat) + reach)
    # 1.01: at the same distance a degree of longitude can lie a little farther than along the parallel
    wide = 360.0 if edge > 89 else reach * 1.01 / math.cos(math.radians(edge))
    phi, out = math.radians(lat), []
    for n in range(low, high + 1):
        for la, lo, region, name in _band(FILE, n):
            east = (lon - lo / 1000 + 540) % 360 - 180          # also across the date line
            if abs(east) > wide or abs(lat - la / 1000) > reach:
                continue
            there, d = math.radians(la / 1000), math.radians(east)
            h = (math.sin((phi - there) / 2) ** 2
                 + math.cos(phi) * math.cos(there) * math.sin(d / 2) ** 2)
            km = 2 * math.degrees(math.asin(min(1.0, math.sqrt(h)))) * _KM
            if km <= WITHIN_KM:
                bearing = math.degrees(math.atan2(
                    math.sin(d) * math.cos(phi),
                    math.cos(there) * math.sin(phi) - math.sin(there) * math.cos(phi) * math.cos(d)))
                out.append((km, bearing, region, name))
    return sorted(out)


def near(lat: Any, lon: Any) -> dict[str, Any] | None:
    """The nearest town: ``{name, name_ko?, region, region_ko?, country, km, direction?, also?,
    country_unclear?, note}``, or ``{none_within_km, note}`` far from all of them. ``country`` is the code
    that GeoNames gives, also where that is disputed. ``direction``: where the position lies as seen from the
    town. ``also``: at most two others that are about as near, first of all one of another country
    (``country_unclear``). None for a value that is no position, and when the list cannot be read."""
    if not all(isinstance(v, int | float) and not isinstance(v, bool) for v in (lat, lon)) \
            or not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    try:
        towns, regions = _towns(lat, lon), _head(FILE)[0]
        if not towns:
            return {"none_within_km": WITHIN_KM, "note": NOTE}
        found = []
        for km, bearing, region, name in towns:
            country, admin, admin_ko = regions[region]
            name, _, ko = name.partition("\t")
            found.append({"name": name, **({"name_ko": ko} if ko else {}), "region": admin,
                          **({"region_ko": admin_ko} if admin_ko else {}), "country": country,
                          "km": round(km, 1) if km < 9.95 else round(km),
                          **({"direction": _DIRS[round(bearing / 45) % 8]} if km >= 0.95 else {})})
    except (OSError, ValueError, KeyError, IndexError, TypeError, OverflowError, RecursionError,
            zlib.error) as e:
        log.warning("the list of places cannot be read: %s", e)
        return None
    first = found[0]
    # borders are not straight and towns have no edge here: up to about twice as far it can be the other one
    others = [t for t in found[1:] if t["name"] != first["name"]]
    abroad = next((t for t in others if t["country"] != first["country"]
                   and t["km"] <= 2 * first["km"] + 2), None)
    also = ([abroad] if abroad else []) + [t for t in others if t["country"] == first["country"]
                                           and t["km"] <= 1.5 * first["km"] + 1]
    return {**first, **({"also": also[:2]} if also else {}), **({"country_unclear": True} if abroad else {}),
            "note": NOTE}


def near_value(value: str) -> dict[str, Any] | None:
    """``near`` for the value of a ``geo`` entity."""
    try:
        lat, lon = map(float, value.split(","))
    except ValueError:
        return None
    return near(lat, lon)


def words(found: dict[str, Any], *, ko: bool = False) -> str:
    """One line for a report or a terminal."""
    if "none_within_km" in found:
        return (f"{found['none_within_km']} km 안에 목록에 있는 도시가 없음" if ko
                else f"no known town within {found['none_within_km']} km")

    def one(t: dict[str, Any]) -> str:
        name = t.get("name_ko") or t["name"] if ko else t["name"]
        region = (t.get("region_ko") if ko else None) or t["region"]
        where = ", ".join(x for x in (region if t["region"] != t["name"] else "", t["country"]) if x)
        if "direction" not in t:
            return (f"{name}({where}) 중심에서 1 km 이내" if ko
                    else f"{name} ({where}), less than 1 km from its centre")
        way = _DIR_WORDS[t["direction"]][ko]
        return (f"{name}({where}) 중심에서 {way}쪽으로 약 {t['km']:.0f} km" if ko
                else f"{name} ({where}), about {t['km']:.0f} km {way} of its centre")

    line = "; ".join(map(one, (found, *found.get("also", ()))))
    if found.get("country_unclear"):
        line += (". 국경 근처라서 어느 나라인지 확실하지 않음" if ko
                 else ". Close to a border: the country is not certain")
    return line if ko else f"near {line}"
