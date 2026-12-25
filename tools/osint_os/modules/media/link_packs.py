"""media.korea_links / media.field_links — ready-made links for the analyst, built offline.

Nothing is contacted: links are attributes, never ``url`` entities (a ``url`` entity can be pivoted on,
which would hand the search term to third parties without a click). Opening a link shows the value in it to
that service.

Only URL patterns that the service or a primary source documents are in ``LINKS`` (source next to each).
A service without a documented pattern is listed with its start page in ``SITES``: open it and type the
value. Patterns seen elsewhere but not proven, left out on purpose (Kagi's public bang list, 2026-12-23;
open each in a browser before moving it up): map.naver.com/?query=, www.marinetraffic.com/en/ais/index/
search/all?keyword=, registry.faa.gov/aircraftinquiry/NNum_Results.aspx?NNumbertxt=, www.snopes.com/?s=,
www.politifact.com/search/?q=. No pattern at all was found for a DART company search, KIPRIS,
VesselFinder or Google Fact Check Explorer. archive.today is left out: Wikipedia blacklisted it in
February 2026 after altered snapshots and an attack run through its visitors.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import quote

from ...core.entities import Entity, Finding
from ...core.module import Context, Module
from ._common import mk

MAX_QUERY = 500
TEXT = frozenset({"keyword", "person", "organization"})

#: pack -> service -> (kind of value, URL template)
LINKS: dict[str, dict[str, tuple[str, str]]] = {
    "korea": {
        # Chromium components/search_engines/prepopulated_engines.json
        "naver": ("text", "https://search.naver.com/search.naver?ie=UTF-8&query={q}"),
        "daum": ("text", "https://search.daum.net/search?w=tot&q={q}"),
        # https://apis.map.kakao.com/web/guide/#mapurl
        "kakaomap_search": ("text", "https://map.kakao.com/link/search/{q}"),
        "kakaomap": ("geo", "https://map.kakao.com/link/map/{lat},{lon}"),
        "kakaomap_roadview": ("geo", "https://map.kakao.com/link/roadview/{lat},{lon}"),
    },
    "aircraft": {
        # tar1090 README-query.md; support.adsbexchange.com "Map Help"
        "adsbexchange": ("icao", "https://globe.adsbexchange.com/?icao={q}"),
        "adsbexchange_registration": ("registration", "https://globe.adsbexchange.com/?reg={q}"),
    },
    "vessels": {
        # https://wiki.openseamap.org/wiki/h:En:Marker_in_URL
        "openseamap": ("geo", "https://map.openseamap.org/?zoom=14&lat={lat}&lon={lon}&mlat={lat}&mlon={lon}"),
    },
    "fact_check": {},
    "web_archives": {
        # https://help.archive.org/help/using-the-wayback-machine/
        "wayback": ("url", "https://web.archive.org/*/{url}"),
        # https://www.loc.gov/programs/web-archiving/for-researchers/searching-the-web-archive/
        "library_of_congress": ("url", "https://webarchive.loc.gov/all/*/{url}"),
        # https://www.nationalarchives.gov.uk/webarchive/ "How to link to an archived website"
        "uk_government": ("url", "https://webarchive.nationalarchives.gov.uk/ukgwa/timeline/{url}"),
    },
}

#: pack -> service -> (kinds of value it is useful for, start page)
SITES: dict[str, dict[str, tuple[frozenset[str], str]]] = {
    "korea": {
        "naver_map": (frozenset({"text", "geo"}), "https://map.naver.com/"),
        "dart": (frozenset({"text"}), "https://dart.fss.or.kr/"),
        "kipris": (frozenset({"text"}), "https://www.kipris.or.kr/"),
    },
    "aircraft": {
        "adsb_fi": (frozenset({"icao", "registration"}), "https://globe.adsb.fi/"),
        "faa_registry": (frozenset({"us_registration"}), "https://registry.faa.gov/aircraftinquiry/"),
    },
    "vessels": {
        "marinetraffic": (frozenset({"mmsi", "imo"}), "https://www.marinetraffic.com/"),
        "vesselfinder": (frozenset({"mmsi", "imo"}), "https://www.vesselfinder.com/"),
    },
    "fact_check": {
        "google_fact_check": (frozenset({"text"}), "https://toolbox.google.com/factcheck/explorer"),
        "snopes": (frozenset({"text"}), "https://www.snopes.com/"),
        "politifact": (frozenset({"text"}), "https://www.politifact.com/"),
    },
    "web_archives": {},
}

_ICAO = re.compile(r"(?=.*\d)[0-9A-F]{6}")
_US_REG = re.compile(r"N[1-9]\d{0,4}|N[1-9]\d{0,3}[A-HJ-NP-Z]|N[1-9]\d{0,2}[A-HJ-NP-Z]{2}")
#: common registration prefixes; a hyphen is needed unless the national format has none (KR, JP, US)
_REG = re.compile(r"HL\d{4}|JA(?:\d{4}|\d{3}[A-Z]|\d{2}[A-Z]{2})|"
                  r"(?:[A-Z]|[A-Z]{2}|[A-Z]\d|\d[A-Z])-[A-Z0-9]{3,5}")
_MMSI = re.compile(r"[2-7]\d{8}")


def imo_valid(number: str) -> bool:
    """IMO ship number check digit: the weighted sum of the first six digits ends in the seventh."""
    return (len(number) == 7 and number.isascii() and number.isdigit()
            and sum(int(d) * w for d, w in zip(number, range(7, 1, -1), strict=False)) % 10 == int(number[6]))


def kinds(entity: Entity) -> dict[str, str]:
    """``{kind of value: value}`` an entity can be used as."""
    v = entity.value.strip()
    if entity.type == "geo":
        return {"geo": v}
    if entity.type == "url":
        return {"url": v}
    if entity.type == "domain":
        return {"url": f"http://{v}/"}
    if entity.type == "aircraft":
        out = {"icao": v}
        reg = str(entity.attrs.get("registration") or "").strip().upper()
        if _US_REG.fullmatch(reg):
            out["registration"] = out["us_registration"] = reg
        elif _REG.fullmatch(reg):
            out["registration"] = reg
        return out
    if entity.type == "vessel":
        return {"imo": v[4:]} if v.startswith("imo:") else {"mmsi": v}
    if entity.type not in TEXT:
        return {}
    out = {"text": v[:MAX_QUERY]}
    if entity.type == "keyword":
        code = v.upper()
        if _ICAO.fullmatch(code):
            out["icao"] = code.lower()
        if _US_REG.fullmatch(code):
            out["registration"] = out["us_registration"] = code
        elif _REG.fullmatch(code):
            out["registration"] = code
        imo = re.sub(r"^IMO ?", "", code)
        if imo_valid(imo):
            out["imo"] = imo
        if _MMSI.fullmatch(code):
            out["mmsi"] = code
    return out


def build(entity: Entity, packs: tuple[str, ...]) -> dict[str, dict[str, Any]]:
    """``{pack: {"links": {...}, "open_and_search": {...}}}``; packs with nothing to offer are absent."""
    have = kinds(entity)
    out: dict[str, dict[str, Any]] = {}
    for pack in packs:
        links = {}
        for service, (kind, template) in LINKS[pack].items():
            if kind not in have:
                continue
            value = have[kind]
            lat, _, lon = value.partition(",") if kind == "geo" else ("", "", "")
            links[service] = template.format(q=quote(value, safe=""), lat=lat, lon=lon,
                                             url=quote(value, safe=":/?&=%+,;@~!$'()*"))
        sites = {service: page for service, (wanted, page) in SITES[pack].items() if wanted & have.keys()}
        entry = {k: v for k, v in (("links", links), ("open_and_search", sites)) if v}
        if entry:
            out[pack] = entry
    return out


class _LinkPack(Module):
    category = "media"
    level = "passive"
    hosts = ()
    timeout = 5.0
    catalog_refs = ()
    volatile_attrs = ("*",)
    packs: tuple[str, ...] = ()
    attr: str = ""

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        found = build(entity, self.packs)
        if not found:
            return
        value: Any = found[self.packs[0]] if len(self.packs) == 1 else found
        upd = mk(entity.type, entity.value, self.name, **{self.attr: value})
        if upd:
            yield upd


class KoreaLinks(_LinkPack):
    name = "media.korea_links"
    title = "Korean search links"
    title_ko = "한국 검색 링크"
    description = (
        "Naver, Daum and KakaoMap links for a name, company, keyword or position, and the start pages of "
        "Naver Map, DART (company filings) and KIPRIS (patents). No network."
    )
    description_ko = (
        "이름, 회사, 키워드, 좌표로 네이버, 다음, 카카오맵 링크를 만들고 네이버 지도, DART(전자공시), "
        "KIPRIS(특허) 첫 화면을 알려 줍니다. 네트워크를 쓰지 않습니다."
    )
    input_types = TEXT | {"geo"}
    output_types = TEXT | {"geo"}
    packs = ("korea",)
    attr = "korea_links"


class FieldLinks(_LinkPack):
    name = "media.field_links"
    title = "Aircraft, ship, fact-check and archive links"
    title_ko = "항공기, 선박, 팩트체크, 웹 아카이브 링크"
    description = (
        "Links by field: aircraft (ICAO address, registration), ships (MMSI, IMO number, position), "
        "fact-checkers, and web archives of a page. No network."
    )
    description_ko = (
        "분야별 링크를 만듭니다: 항공기(ICAO 주소, 등록기호), 선박(MMSI, IMO 번호, 좌표), 팩트체크 사이트, "
        "웹 페이지의 과거 저장본. 네트워크를 쓰지 않습니다."
    )
    input_types = TEXT | {"geo", "url", "domain", "aircraft", "vessel"}
    output_types = TEXT | {"geo", "url", "domain", "aircraft", "vessel"}
    packs = ("aircraft", "vessels", "fact_check", "web_archives")
    attr = "field_links"
