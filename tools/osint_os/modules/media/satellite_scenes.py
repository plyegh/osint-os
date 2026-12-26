"""media.satellite_scenes — recent Sentinel-2 images of a place (passive, no key).

``POST https://earth-search.aws.element84.com/v1/search`` (STAC API, https://github.com/Element84/earth-search):
free, no guaranteed service. Only the catalogue is asked; no image is downloaded. The position is rounded to
0.01 degrees (about 1 km) before it is sent: a scene is about 110 km wide. Sentinel data has to be credited as
"Copernicus Sentinel data [year]" (https://ads.atmosphere.copernicus.eu/licences/ec-sentinel).

Settings: ``days`` (30, at most 365) and ``max_scenes`` (5, at most 20).
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import _check_status, as_dict, info, loads, mk, opt_int, rel, s

API = "https://earth-search.aws.element84.com/v1"
COLLECTION = "sentinel-2-l2a"
LIMIT = 100
_ID = re.compile(r"[A-Za-z0-9_.\-]{1,100}")
_DATE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|\+00:00)")


def build_query(lat: float, lon: float, now: datetime, days: int) -> dict[str, Any]:
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    return {
        "collections": [COLLECTION],
        "intersects": {"type": "Point", "coordinates": [round(lon, 2), round(lat, 2)]},
        "datetime": f"{(now - timedelta(days=days)).strftime(fmt)}/{now.strftime(fmt)}",
        "sortby": [{"field": "properties.datetime", "direction": "desc"}],
        "fields": {"include": ["id", "properties.datetime", "properties.eo:cloud_cover",
                               "properties.platform", "assets.thumbnail"]},
        "limit": LIMIT,
    }


def parse_scene(raw: Any) -> dict[str, Any] | None:
    f = as_dict(raw)
    p = as_dict(f.get("properties"))
    id_, when, cloud = f.get("id"), p.get("datetime"), p.get("eo:cloud_cover")
    if not (isinstance(id_, str) and _ID.fullmatch(id_) and isinstance(when, str) and _DATE.fullmatch(when)):
        return None
    try:
        datetime.fromisoformat(when[:19])
    except ValueError:
        return None
    if not isinstance(cloud, (int, float)) or isinstance(cloud, bool) or not 0 <= cloud <= 100:
        cloud = None
    preview = as_dict(as_dict(f.get("assets")).get("thumbnail")).get("href")
    return {
        "id": id_, "time": when[:19] + "Z", "cloud": None if cloud is None else round(cloud, 1),
        "platform": s(p.get("platform"), 40),
        "item": f"{API}/collections/{COLLECTION}/items/{quote(id_, safe='')}",
        "preview": preview if isinstance(preview, str) and preview.startswith("https://") else None,
    }


class SatelliteScenes(Module):
    name = "media.satellite_scenes"
    title = "Recent satellite images (Sentinel-2)"
    title_ko = "최근 위성 사진(Sentinel-2)"
    description = (
        "The clearest Sentinel-2 images of a place from the last 30 days: date, cloud cover and preview "
        "link. One pixel is 10 m, and cloud cover is for the whole scene (about 110 km wide), not for the "
        "spot. The position is sent to Element 84 Earth Search, rounded to about 1 km. "
        "Contains Copernicus Sentinel data."
    )
    description_ko = (
        "최근 30일 동안 그 장소를 찍은 Sentinel-2 위성 사진 중 구름이 적은 것의 날짜, 구름 비율, 미리보기 "
        "링크를 가져옵니다. 한 픽셀은 10 m이고, 구름 비율은 그 지점이 아니라 장면 전체(너비 약 110 km)의 "
        "값입니다. 좌표는 약 1 km 단위로 반올림해 Element 84 Earth Search로 보냅니다. "
        "Copernicus Sentinel 데이터를 포함합니다."
    )
    category = "media"
    input_types = frozenset({"geo"})
    output_types = frozenset({"geo", "url"})
    level = "passive"
    hosts = ("earth-search.aws.element84.com",)
    probe = ("geo", "48.8584,2.2945")     # Eiffel Tower
    rate_per_host = 1.0
    timeout = 60.0
    catalog_refs = ()
    volatile_attrs = ("satellite_scenes",)
    history = True

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        lat, lon = (float(x) for x in entity.value.split(","))
        days = opt_int(ctx, n, "days", 30, 1, 365)
        cap = opt_int(ctx, n, "max_scenes", 5, 1, 20)
        resp = await ctx.http.post(f"{API}/search", json=build_query(lat, lon, datetime.now(UTC), days),
                                   max_bytes=8_000_000, timeout=40.0)
        _check_status(resp, "earth-search")
        if resp.truncated:
            raise ModuleError("earth-search: response exceeded the size limit")
        feats = as_dict(loads(resp.content, "earth-search")).get("features")
        if not isinstance(feats, list):
            raise ModuleError("earth-search: unexpected response")
        scenes = [x for x in map(parse_scene, feats[:LIMIT]) if x]
        if feats and not scenes:
            raise ModuleError("earth-search: no scene in the answer could be read")
        ev = await ctx.save_evidence(resp.content, url=resp.url, content_type="application/json",
                                     entity_ids=[entity.id], note=f"{n}: Sentinel-2 scenes, last {days} days")
        yield ev
        if not scenes:
            yield info(f"earth-search: no Sentinel-2 scene of this place in the last {days} days (the open "
                       "sea and the poles are not photographed)", "no_result")
            return
        clearest = sorted(scenes, key=lambda x: 101 if x["cloud"] is None else x["cloud"])[:cap]
        upd = mk("geo", entity.value, n, evidence=ev.sha256, satellite_scenes={
            "days": days, "found": len(scenes), "listed": len(clearest),
            "newest": max(x["time"] for x in scenes),
            "attribution": f"Copernicus Sentinel data {max(x['time'] for x in scenes)[:4]}"})
        if upd:
            yield upd
        for x in sorted(clearest, key=lambda x: x["time"], reverse=True):
            attrs = {"evidence": ev.sha256, "title": f"Sentinel-2 {x['time'][:10]}", "scene": x["id"],
                     "date": x["time"], "cloud_cover_percent": x["cloud"], "platform": x["platform"],
                     "catalogue_url": x["item"], "attribution": f"Copernicus Sentinel data {x['time'][:4]}"}
            u = (mk("url", x["preview"], n, kind="satellite_preview", **attrs)
                 or mk("url", x["item"], n, kind="satellite_catalogue_entry", **attrs))
            if u:
                yield u
                yield rel(entity, u, "mentions", n, relation="satellite_scene", date=x["time"],
                          cloud_cover_percent=x["cloud"])
        if len(scenes) > len(clearest):
            yield info(f"earth-search: {len(scenes)}{' or more' if len(feats) >= LIMIT else ''} scenes in "
                       f"the last {days} days; the {len(clearest)} with the least cloud are listed",
                       "partial")
