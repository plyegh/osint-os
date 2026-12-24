"""media.aircraft / media.vessel — last reported position of one aircraft or ship (passive, no key).

Aircraft: ``GET https://opendata.adsb.fi/api/v2/hex/<hex>`` (https://github.com/adsbfi/opendata, answers in
the ADS-B Exchange v2 format): 1 request/s, personal non-commercial use only, adsb.fi must be cited with a
link. Owners can be private persons, so only the fields in ``AIRCRAFT_FIELDS`` are read *and* stored as
evidence: an owner name in the answer (``ownOp``) never reaches the case.

Vessels: ``https://meri.digitraffic.fi/api/ais/v1`` (swagger: ``/swagger/openapi.json``): CC BY 4.0,
``locations`` and ``vessels`` cover the last 24 hours, gzip is mandatory (the engine's client always asks
for it). Receivers cover Finnish and Baltic waters only and fishing vessels are filtered out, so an empty
answer is worded as "not seen there", never as "does not exist".
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import _check_status, as_dict, as_list, fetch_json, first, info, loads, mk, rel, s, warn
from .link_packs import imo_valid

ADSB = "https://opendata.adsb.fi/api/v2/hex/"
ADSB_SOURCE = "adsb.fi (https://adsb.fi/), personal non-commercial use only"
AIRCRAFT_FIELDS = ("hex", "type", "flight", "r", "t", "desc", "lat", "lon", "alt_baro", "gs", "track", "seen",
                   "seen_pos", "dbFlags")
_PIA, _LADD = 4, 8      # dbFlags bits, readsb README-json.md

AIS = "https://meri.digitraffic.fi/api/ais/v1"
AIS_SOURCE = "Fintraffic / digitraffic.fi, license CC 4.0 BY"
AIS_AREA = "this source covers only Finnish and Baltic waters and leaves out fishing vessels"
MAX_SHIPS = 3           # ships reporting the same IMO number
_NAV = {0: "under way using engine", 1: "at anchor", 2: "not under command",
        3: "restricted manoeuvrability", 4: "constrained by draught", 5: "moored", 6: "aground",
        7: "engaged in fishing", 8: "under way sailing"}


def num(v: Any, lo: float, hi: float) -> float | int | None:
    """``v`` when it is a number in [lo, hi]; NaN, booleans and huge integers are refused."""
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and lo <= v <= hi else None


def utc(seconds: float | None) -> str | None:
    """ISO time, or None for a value that cannot be the time of a recent report."""
    if seconds is None or not 946_684_800 <= seconds <= datetime.now(UTC).timestamp() + 86_400:
        return None
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def position(entity: Entity, lat: Any, lon: Any, time: str | None, module: str,
             **attrs: Any) -> list[Finding]:
    """The ``geo`` entity and its relation; empty when the coordinates are missing or impossible."""
    la, lo = num(lat, -90, 90), num(lon, -180, 180)
    if la is None or lo is None:
        return []
    g = mk("geo", f"{la:.6f},{lo:.6f}", module, time=time,
           suspect=True if abs(la) < 1e-6 and abs(lo) < 1e-6 else None, **attrs)
    if g is None:
        return []
    out: list[Finding] = [g, rel(entity, g, "located_at", module, time=time)]
    if time is None:
        out.append(warn(f"{module}: the source gave no usable time for this position"))
    return out


def _clean(d: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if v is not None}


class Aircraft(Module):
    name = "media.aircraft"
    title = "Aircraft position (adsb.fi)"
    title_ko = "항공기 위치(adsb.fi)"
    description = (
        "Where volunteer receivers hear an aircraft now: position, time, height, call sign, registration and "
        "type, from its ICAO address. Not heard does not mean that it does not exist. Owner names are not "
        "collected. Data: adsb.fi, for personal non-commercial use only; cite adsb.fi with a link."
    )
    description_ko = (
        "ICAO 주소로 자원봉사 수신기가 지금 수신하는 항공기의 위치, 시각, 고도, 호출부호, 등록기호, 기종을 "
        "가져옵니다. 수신되지 않아도 없는 항공기라는 뜻은 아닙니다. 소유자 이름은 수집하지 않습니다. "
        "데이터: adsb.fi, 개인의 비상업적 용도만 허용되며 adsb.fi 링크와 함께 출처를 밝혀야 합니다."
    )
    category = "media"
    input_types = frozenset({"aircraft"})
    output_types = frozenset({"aircraft", "geo"})
    level = "passive"
    hosts = ("opendata.adsb.fi",)
    rate_per_host = 1.0
    timeout = 60.0
    catalog_refs = ()
    volatile_attrs = ("adsb.altitude_ft", "adsb.speed_kn", "adsb.track_deg", "altitude_ft", "time")
    history = True

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        resp = await ctx.http.get(ADSB + entity.value, max_bytes=1_000_000)
        _check_status(resp, "adsb.fi")
        if resp.truncated:
            raise ModuleError("adsb.fi: response exceeded the size limit")
        data = as_dict(loads(resp.content, "adsb.fi"))
        if not isinstance(data.get("ac"), list):
            raise ModuleError("adsb.fi: unexpected response")
        msg = s(data.get("msg"), 200)
        if not data["ac"] and msg and msg.lower() != "no error":
            raise ModuleError(f"adsb.fi: {msg}")
        ac = next((a for a in map(as_dict, first(data["ac"], 100))
                   if str(a.get("hex")).lower() == entity.value), None)
        if data["ac"] and ac is None:
            raise ModuleError("adsb.fi: the answer is not about this aircraft")
        kept = {}
        if ac:
            last = as_dict(ac.get("lastPosition"))
            kept = {k: ac[k] for k in AIRCRAFT_FIELDS if isinstance(ac.get(k), (str, int, float))}
            if last:
                kept["lastPosition"] = {k: num(last.get(k), -1e9, 1e9) for k in ("lat", "lon", "seen_pos")}
        ev = await ctx.save_evidence(
            json.dumps({"now": num(data.get("now"), 0, 1e14), "ac": [kept] if ac else []}).encode(),
            url=resp.url, content_type="application/json", entity_ids=[entity.id],
            note=f"{n}: adsb.fi, reduced to the fields in use; owner data is not stored")
        yield ev
        if not ac:
            yield info("adsb.fi: not heard by its receivers right now (on the ground, switched off or out of "
                       "range); this does not mean that the aircraft does not exist",
                       "not_heard_adsb")
            return
        now = num(data.get("now"), 0, 1e14)
        if now is None:
            now = ev.retrieved_at
        elif now > 1e11:        # milliseconds in the v2 API, seconds in readsb's own files
            now /= 1000
        # lat/lon are dropped after 60 s without an update; lastPosition keeps the older one
        pos = kept if num(kept.get("lat"), -90, 90) is not None else as_dict(kept.get("lastPosition"))
        age = num(pos.get("seen_pos"), 0, 1e9)
        flags = num(kept.get("dbFlags"), 0, 1 << 20)
        flags = flags if isinstance(flags, int) else 0
        ground = kept.get("alt_baro") == "ground"
        height = num(kept.get("alt_baro"), -5000, 200_000)
        upd = mk("aircraft", entity.value, n, evidence=ev.sha256, registration=s(kept.get("r"), 20),
                 adsb=_clean({
            "callsign": s(kept.get("flight"), 20), "type": s(kept.get("t"), 20),
            "type_name": s(kept.get("desc"), 100), "on_ground": True if ground else None,
            "altitude_ft": height,
            "speed_kn": num(kept.get("gs"), 0, 5000), "track_deg": num(kept.get("track"), 0, 360),
            "privacy_address": "temporary address (PIA): it does not identify one aircraft"
            if flags & _PIA else None,
            "limited_display": "the operator asked for limited display (LADD)" if flags & _LADD else None,
            "source": ADSB_SOURCE}))
        if upd:
            yield upd
        time = utc(now - age) if age is not None else None
        found = position(entity, pos.get("lat"), pos.get("lon"), time, n, evidence=ev.sha256,
                         # the height is of now; it does not belong to an older position
                         source=ADSB_SOURCE, altitude_ft=height if pos is kept else None,
                         position_source=s(kept.get("type"), 30))
        for f in found:
            yield f
        if not found:
            yield info("adsb.fi: the aircraft is heard, but its position is not known")


class Vessel(Module):
    name = "media.vessel"
    title = "Ship position, Finnish and Baltic waters (Digitraffic)"
    title_ko = "선박 위치, 핀란드와 발트해(Digitraffic)"
    description = (
        "Last position of a ship in the past 24 hours, with name, call sign, IMO number and destination as "
        "the ship reports them (AIS), from its MMSI or IMO number. Covers only Finnish and Baltic waters, "
        "without fishing vessels: not seen there does not mean that the ship does not exist. "
        "Data: Fintraffic / digitraffic.fi, CC BY 4.0."
    )
    description_ko = (
        "MMSI나 IMO 번호로 지난 24시간 동안의 마지막 선박 위치와, 선박이 스스로 알린(AIS) 이름, 호출부호, "
        "IMO 번호, 목적지를 가져옵니다. 핀란드와 발트해만 다루고 어선은 빠져 있으므로, 여기에 없어도 "
        "없는 선박이라는 뜻은 아닙니다. 데이터: Fintraffic / digitraffic.fi, CC BY 4.0."
    )
    category = "media"
    input_types = frozenset({"vessel"})
    output_types = frozenset({"vessel", "geo"})
    level = "passive"
    hosts = ("meri.digitraffic.fi",)
    rate_per_host = 1.0
    timeout = 90.0
    catalog_refs = ()
    volatile_attrs = ("ais.reported", "course_deg", "heading_deg", "speed_kn", "time")
    history = True

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        if entity.value.startswith("imo:"):
            async for f in self._by_imo(ctx, entity):
                yield f
            return
        located = False
        async for f in self._locate(ctx, entity):
            located = located or isinstance(f, Entity)
            yield f
        got = await fetch_json(ctx, f"{AIS}/vessels/{int(entity.value)}", what="digitraffic ship data",
                               max_bytes=1_000_000)
        if got:
            yield got.evidence
            rec = as_dict(got.data)
            if rec.get("mmsi") != int(entity.value):
                raise ModuleError("digitraffic: the answer is not about this ship")
            upd = self._static(entity.value, rec, got.evidence.sha256)
            if upd:
                yield upd
        if not located:
            yield info(f"digitraffic: {'no position' if got else 'not seen'} in the last 24 hours; "
                       f"{AIS_AREA}, so this does not mean that the ship does not exist", "not_seen_baltic")

    async def _by_imo(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        """Ships that reported this IMO number; the crew types it in, so several can claim the same."""
        got = await fetch_json(ctx, f"{AIS}/vessels", what="digitraffic ship list", not_found_ok=False)
        if got is None or not isinstance(got.data, list):
            raise ModuleError("digitraffic: unexpected response")
        yield got.evidence
        imo = int(entity.value[4:])
        recs = [r for r in map(as_dict, got.data) if r.get("imo") == imo]
        if not recs:
            yield info(f"digitraffic: no ship reported this IMO number in the last 24 hours; {AIS_AREA}, "
                       "so this does not mean that the ship does not exist", "not_seen_baltic")
        if len(recs) > 1:
            yield warn(f"digitraffic: {len(recs)} ships report this IMO number; at most one can be right")
        for rec in first(recs, MAX_SHIPS):
            mmsi = num(rec.get("mmsi"), 0, 999_999_999)
            ship = self._static(f"{mmsi:09d}", rec, got.evidence.sha256) if isinstance(mmsi, int) else None
            if ship is None:
                continue
            yield ship
            yield rel(entity, ship, "mentions", self.name, relation="reports_this_imo_number")
            located = False
            async for f in self._locate(ctx, ship):
                located = located or isinstance(f, Entity)
                yield f
            if not located:
                yield info(f"digitraffic: no position of {ship.value} in the last 24 hours; {AIS_AREA}",
                           "not_seen_baltic")

    def _static(self, mmsi: str, rec: dict[str, Any], ev: str) -> Entity | None:
        imo = str(rec.get("imo"))
        draught = num(rec.get("draught"), 1, 255)
        stamp = num(rec.get("timestamp"), 0, 1e14)
        return mk("vessel", mmsi, self.name, evidence=ev, ais=_clean({
            "name": s(rec.get("name"), 40), "callsign": s(rec.get("callSign"), 20),
            "imo": imo if imo_valid(imo) else None, "ship_type": num(rec.get("shipType"), 1, 255),
            "destination": s(rec.get("destination"), 40), "draught_m": draught / 10 if draught else None,
            "reported": utc(stamp / 1000) if stamp else None,
            "note": "typed in by the crew, not checked", "source": AIS_SOURCE}))

    async def _locate(self, ctx: Context, ship: Entity) -> AsyncIterator[Finding]:
        mmsi = int(ship.value)
        got = await fetch_json(ctx, f"{AIS}/locations", params={"mmsi": str(mmsi)},
                               what="digitraffic position", max_bytes=1_000_000, not_found_ok=False)
        data = as_dict(got.data) if got else {}
        if got is None or not isinstance(data.get("features"), list):
            raise ModuleError("digitraffic: unexpected response")
        yield got.evidence
        feats = [f for f in map(as_dict, first(data["features"], 100)) if f.get("mmsi") == mmsi]
        if data["features"] and not feats:
            raise ModuleError("digitraffic: the answer is not about this ship")
        if not feats:
            return

        def stamp(f: dict[str, Any]) -> float:
            return num(as_dict(f.get("properties")).get("timestampExternal"), 0, 1e14) or 0

        last = max(feats, key=stamp)
        p = as_dict(last.get("properties"))
        lon, lat = (as_list(as_dict(last.get("geometry")).get("coordinates")) + [None, None])[:2]
        nav = num(p.get("navStat"), 0, 15)
        for f in position(ship, lat, lon, utc(stamp(last) / 1000), self.name, evidence=got.evidence.sha256,
                          source=AIS_SOURCE, status=_NAV.get(nav) if isinstance(nav, int) else None,
                          speed_kn=num(p.get("sog"), 0, 102.2), course_deg=num(p.get("cog"), 0, 359.9),
                          heading_deg=num(p.get("heading"), 0, 359)):
            yield f
