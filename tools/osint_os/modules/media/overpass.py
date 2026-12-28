"""media.overpass — named OpenStreetMap features near a coordinate (passive, overpass-api.de).

One small query per run (default radius 150 m, max 1000 m, max 50 results), politely rate
limited. The query is built only from the normalised float coordinates and integer settings,
so no untrusted text reaches Overpass QL. Each feature becomes a ``geo`` entity with its name,
OSM id and selected tags, linked from the input position with ``mentions`` (relation attrs
``relation=nearby``, ``distance_m``).
"""

from __future__ import annotations

import math
from collections.abc import AsyncIterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import _check_status, as_dict, as_list, clip, info, loads, mk, opt_int, rel, s

API = "https://overpass-api.de/api/interpreter"
TAG_KEYS = (
    "name",
    "name:en",
    "amenity",
    "shop",
    "tourism",
    "building",
    "highway",
    "railway",
    "leisure",
    "historic",
    "office",
    "landuse",
    "natural",
    "addr:street",
    "addr:housenumber",
    "addr:city",
    "addr:postcode",
    "operator",
    "brand",
    "website",
    "wikidata",
    "opening_hours",
)


def build_query(lat: float, lon: float, radius: int, limit: int) -> str:
    return (
        f"[out:json][timeout:25];"
        f"(node(around:{radius},{lat:.6f},{lon:.6f})[name];"
        f"way(around:{radius},{lat:.6f},{lon:.6f})[name];"
        f"relation(around:{radius},{lat:.6f},{lon:.6f})[name];);"
        f"out center qt {limit};"
    )


def haversine_m(a: tuple[float, float], b: tuple[float, float]) -> float:
    la1, lo1, la2, lo2 = map(math.radians, (*a, *b))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 2 * 6371008.8 * math.asin(min(1.0, math.sqrt(h)))


def _coord(el: dict[str, Any]) -> tuple[float, float] | None:
    src = el if "lat" in el else as_dict(el.get("center"))
    lat, lon = src.get("lat"), src.get("lon")
    if not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (lat, lon)):
        return None
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    return float(lat), float(lon)


class Overpass(Module):
    name = "media.overpass"
    title = "Nearby OSM features (Overpass)"
    title_ko = "주변 OSM 장소 (Overpass)"
    description = "Named OpenStreetMap features within a small radius of a position (overpass-api.de)."
    description_ko = "좌표 주변의 이름 있는 OpenStreetMap 장소를 찾아요(overpass-api.de)."
    category = "media"
    input_types = frozenset({"geo"})
    output_types = frozenset({"geo"})
    level = "passive"
    hosts = ("overpass-api.de",)
    probe = ("geo", "48.8584,2.2945")     # Eiffel Tower
    rate_per_host = 0.2
    timeout = 60.0
    catalog_refs = ("overpass-api",)
    history = True

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        lat_s, lon_s = entity.value.split(",")
        origin = (float(lat_s), float(lon_s))
        radius = opt_int(ctx, n, "radius_m", 150, 10, 1000)
        limit = opt_int(ctx, n, "max_results", 50, 1, 200)
        resp = await ctx.http.post(
            API, data={"data": build_query(*origin, radius, limit)}, max_bytes=5_000_000, timeout=40.0
        )
        _check_status(resp, "overpass")
        if resp.truncated:
            raise ModuleError("overpass: response exceeded the size limit")
        ev = await ctx.save_evidence(
            resp.content, url=resp.url, content_type="application/json", note=f"{n}: radius {radius} m"
        )
        yield ev
        data = as_dict(loads(resp.content, "overpass"))
        if "elements" not in data:
            raise ModuleError(f"overpass: unexpected response ({clip(data.get('remark', ''), 200)})")
        if len(as_list(data["elements"], limit * 2)) >= limit:
            yield info(f"overpass: the first {limit} places, there may be more (modules.{n}.max_results)",
                       "partial")
        feats = []
        for el in as_list(data.get("elements"), limit * 2):
            el = as_dict(el)
            tags = as_dict(el.get("tags"))
            name = s(tags.get("name"), 200)
            c = _coord(el)
            etype, eid = s(el.get("type"), 10), el.get("id")
            if not name or c is None or etype not in ("node", "way", "relation") or not isinstance(eid, int):
                continue
            feats.append((haversine_m(origin, c), name, c, f"{etype}/{eid}", tags))
        for dist, name, c, osm, tags in sorted(feats, key=lambda x: x[0])[:limit]:
            g = mk(
                "geo",
                f"{c[0]:.6f},{c[1]:.6f}",
                n,
                evidence=ev.sha256,
                name=name,
                osm=osm,
                osm_url=f"https://www.openstreetmap.org/{osm}",
                attribution="© OpenStreetMap contributors, ODbL 1.0",
                tags={k: clip(tags[k], 200) for k in TAG_KEYS if isinstance(tags.get(k), str)},
            )
            if g is None or g.id == entity.id:
                continue
            yield g
            yield rel(entity, g, "mentions", n, relation="nearby", distance_m=round(dist, 1))
