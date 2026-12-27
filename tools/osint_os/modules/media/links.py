"""media.reverse_image_links / media.geo_links — analyst links, built offline (no network).

These modules never contact anything: they only attach URLs for the analyst to open by hand.
Opening a reverse-image link shares the *image URL* (never a local file) with that service;
local-only images get a note to upload manually if the analyst chooses to.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from urllib.parse import quote

from ...core.entities import Entity, Finding, InvalidEntity, normalize
from ...core.module import Context, Module
from ._common import mk


def reverse_image_links(image_url: str) -> dict[str, str]:
    u = quote(image_url, safe="")
    return {
        "google_lens": f"https://lens.google.com/uploadbyurl?url={u}",
        "bing_visual_search": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&form=SBIVSP&sbisrc=UrlPaste&q=imgurl:{u}",
        "yandex_images": f"https://yandex.com/images/search?rpt=imageview&url={u}",
        "tineye": f"https://tineye.com/search?url={u}",
    }


def geo_links(lat: float, lon: float, zoom: int = 17) -> dict[str, str]:
    la, lo = f"{lat:.6f}", f"{lon:.6f}"
    overpass_q = quote(f"[out:json][timeout:25];nwr(around:250,{la},{lo})[name];out center;", safe="")
    return {
        "openstreetmap": f"https://www.openstreetmap.org/?mlat={la}&mlon={lo}#map={zoom}/{la}/{lo}",
        "google_maps": f"https://www.google.com/maps/search/?api=1&query={la},{lo}",
        "bing_maps": f"https://www.bing.com/maps?cp={la}~{lo}&lvl={zoom}&style=h",
        "yandex_maps": f"https://yandex.com/maps/?ll={lo},{la}&z={zoom}&pt={lo},{la}",
        # the EO Browser of Sentinel Hub closed on 2026-03-20; this one takes the same parameters
        "copernicus_browser": f"https://browser.dataspace.copernicus.eu/?zoom=14&lat={la}&lng={lo}",
        "mapillary": f"https://www.mapillary.com/app/?lat={la}&lng={lo}&z={zoom}",
        "wikimapia": f"https://wikimapia.org/#lang=en&lat={la}&lon={lo}&z={zoom}&m=w",
        "overpass_turbo": f"https://overpass-turbo.eu/?Q={overpass_q}&C={la};{lo};{zoom}&R",
    }


def _image_url(entity: Entity) -> str | None:
    for cand in (entity.attrs.get("url"), entity.value if entity.type in ("url", "image") else None):
        if isinstance(cand, str):
            try:
                return normalize("url", cand)
            except InvalidEntity:
                continue
    return None


class ReverseImageLinks(Module):
    name = "media.reverse_image_links"
    title = "Reverse image search links"
    title_ko = "역방향 이미지 검색 링크"
    description = "Google Lens, Bing Visual Search, Yandex and TinEye links for an image URL (no network)."
    description_ko = (
        "이미지 URL을 Google Lens, Bing, Yandex, TinEye에서 찾는 링크를 만듭니다(네트워크 사용 안 "
        "함)."
    )
    category = "media"
    input_types = frozenset({"image", "url"})
    output_types = frozenset({"image", "url"})
    level = "passive"
    hosts = ()
    timeout = 5.0
    catalog_refs = ("tineye", "yandex-images", "bing-visual-image-search")
    volatile_attrs = ("*",)

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        url = _image_url(entity)
        if url is None:
            upd = mk(
                entity.type,
                entity.value,
                self.name,
                reverse_image_links={
                    "note": "local image only: upload it manually to a reverse-image service if appropriate; "
                    "OSINT OS never uploads files automatically"
                },
            )
        else:
            upd = mk(entity.type, entity.value, self.name, reverse_image_links=reverse_image_links(url))
        if upd:
            yield upd


class GeoLinks(Module):
    name = "media.geo_links"
    title = "Map links for a position"
    title_ko = "좌표의 지도 링크"
    description = (
        "OpenStreetMap, Google/Bing/Yandex Maps, Copernicus Browser, Mapillary, Wikimapia "
        "and Overpass Turbo links for a coordinate (no network)."
    )
    description_ko = (
        "좌표를 OpenStreetMap, Google, Bing, Yandex 지도와 위성 및 거리 사진 서비스에서 여는 링크를 "
        "만듭니다(네트워크 사용 안 함)."
    )
    category = "media"
    input_types = frozenset({"geo"})
    output_types = frozenset({"geo"})
    level = "passive"
    hosts = ()
    timeout = 5.0
    catalog_refs = ("mapillary",)
    volatile_attrs = ("*",)

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        lat_s, lon_s = entity.value.split(",")
        upd = mk("geo", entity.value, self.name, map_links=geo_links(float(lat_s), float(lon_s)))
        if upd:
            yield upd
