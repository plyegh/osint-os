"""media.aircraft, media.vessel, media.satellite_scenes (synthetic fixtures, shaped after the API docs)."""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import FakeContext, resp, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import ModuleError
from osint_os.core.net import PolicyHttpClient
from osint_os.modules.media.link_packs import FieldLinks
from osint_os.modules.media.satellite_scenes import SatelliteScenes, build_query
from osint_os.modules.media.sun import parse_when
from osint_os.modules.media.transport import Aircraft, Vessel, num, utc

FIX = Path(__file__).parent / "fixtures"
PLANE = Entity("aircraft", "461E1A")
SHIP, IMO = Entity("vessel", "230000000"), Entity("vessel", "IMO 9074729")
PLACE = Entity("geo", "37.566512,126.978345")
HEX = "https://opendata.adsb.fi/api/v2/hex/461e1a"
AIS = "https://meri.digitraffic.fi/api/ais/v1"
LOC = {"mmsi": "230000000"}
SEARCH = "https://earth-search.aws.element84.com/v1/search"
EMPTY = {"type": "FeatureCollection", "features": []}


def load(name: str):
    return json.loads((FIX / f"{name}.synthetic.json").read_bytes())


def said(r) -> str:
    return " ".join(x.message for x in r.logs)


async def plane(body, status=200):
    ctx = FakeContext(Aircraft)
    ctx.http.add(HEX, resp(body, status=status))
    return ctx, await run_module(Aircraft, ctx, PLANE)


# ------------------------------------------------------------------ aircraft
async def test_aircraft_position_time_and_terms():
    ctx, r = await plane(load("adsbfi_hex"))
    a = r.get("aircraft", "461e1a").attrs
    assert a["registration"] == "OH-ABC" and a["adsb"]["callsign"] == "FIN123" and "LADD" in str(a["adsb"])
    assert "https://adsb.fi/" in a["adsb"]["source"] and "non-commercial" in a["adsb"]["source"]
    g = r.get("geo", "60.300000,24.900000").attrs
    assert g["time"] == "2025-12-17T19:33:20Z" and "adsb.fi" in g["source"]      # now - seen_pos
    assert parse_when(g["time"])                                                 # media.sun can use it
    assert r.rels("located_at") == {("aircraft:461e1a", "geo:60.300000,24.900000")}
    assert "non-commercial" in Aircraft.description and Aircraft.rate_per_host <= 1


async def test_aircraft_owner_is_never_stored():
    ctx, r = await plane(load("adsbfi_hex"))
    stored = b"".join(ctx.evidence.values()).decode() + str([getattr(f, "attrs", "") for f in r.findings])
    assert "Jane" not in stored and "ownOp" not in stored and "OH-ABC" in stored


async def test_aircraft_last_position_ground_and_seconds():
    body = load("adsbfi_hex")
    ac = body["ac"][0]
    del ac["lat"], ac["lon"], ac["seen_pos"]
    ac.update(alt_baro="ground", lastPosition={"lat": 1.5, "lon": 2.5, "seen_pos": 3610, "who": "Jane"})
    body["now"] = 1766000010
    ctx, r = await plane(body)
    assert r.get("geo", "1.500000,2.500000").attrs["time"] == "2025-12-17T18:33:20Z"
    assert r.get("aircraft", "461e1a").attrs["adsb"]["on_ground"] is True
    assert b"Jane" not in b"".join(ctx.evidence.values())
    del ac["lastPosition"]
    ac["rr_lat"], ac["rr_lon"] = 1, 2       # a rough guess, not a position
    _, r = await plane(body)
    assert not r.values("geo") and "position is not known" in said(r)


async def test_aircraft_not_heard_is_not_absence():
    _, r = await plane({"ac": [], "msg": "No error", "now": 1766000010000, "total": 0})
    assert not r.entities and "does not mean" in said(r)


@pytest.mark.parametrize(("body", "status", "code"), [
    (b"", 429, "rate_limited"), ({}, 404, "error"), (b"<html>", 200, "error"), ({"ac": None}, 200, "error"),
    ([], 200, "error"), ({"ac": [], "msg": "server down"}, 200, "error"),
    ({"ac": [{"hex": "~461e1a"}]}, 200, "error"), ({"ac": [1]}, 200, "error"),
])
async def test_aircraft_failures(body, status, code):
    with pytest.raises(ModuleError) as err:
        await plane(body, status)
    assert err.value.code == code


async def test_aircraft_hostile_values():
    body = load("adsbfi_hex")
    body["now"] = 10**400
    body["ac"][0].update(lat=10**400, lon=float("nan"), gs=True, dbFlags=1.5, r={"x": 1}, t="A" * 9999)
    _, r = await plane(body)
    a = r.get("aircraft", "461e1a").attrs
    assert not r.values("geo") and "registration" not in a and "speed_kn" not in a["adsb"]
    assert len(a["adsb"]["type"]) <= 21


def test_num_and_utc():
    assert num(True, 0, 5) is None and num(float("nan"), 0, 5) is None and num("1", 0, 5) is None
    assert utc(None) is None and utc(0) is None and utc(1e13) is None


# ------------------------------------------------------------------ vessel
def ship_ctx(loc, static) -> FakeContext:
    ctx = FakeContext(Vessel)
    ctx.http.add(f"{AIS}/locations", loc, params=LOC)
    ctx.http.add(f"{AIS}/vessels/230000000", static)
    return ctx


async def test_vessel_by_mmsi():
    ctx = ship_ctx(resp(load("digitraffic_location")), resp(load("digitraffic_vessel")))
    r = await run_module(Vessel, ctx, SHIP)
    g = r.get("geo", "60.150000,24.950000").attrs
    assert g["time"] == "2025-12-17T19:33:20Z" and g["status"] == "moored" and "CC 4.0 BY" in g["source"]
    assert "heading_deg" not in g and "course_deg" not in g         # 511 and 360 mean "not available"
    ais = r.get("vessel", "230000000").attrs["ais"]
    assert ais["name"] == "TEST SHIP" and ais["imo"] == "9074729" and ais["draught_m"] == 6.8
    assert r.rels("located_at") == {("vessel:230000000", "geo:60.150000,24.950000")} and not r.logs


async def test_vessel_not_seen_is_not_absence():
    r = await run_module(Vessel, ship_ctx(resp(EMPTY), resp({}, status=404)), SHIP)
    assert not r.entities and "not seen" in said(r)
    assert "Baltic" in said(r) and "fishing" in said(r) and "does not mean" in said(r)
    r = await run_module(Vessel, ship_ctx(resp(EMPTY), resp(load("digitraffic_vessel"))), SHIP)
    assert r.values("vessel") and "no position" in said(r)
    assert "Baltic" in Vessel.description and "발트해" in Vessel.description_ko


async def test_vessel_by_imo():
    ship = load("digitraffic_vessel")
    ctx = ship_ctx(resp(load("digitraffic_location")), resp({}, status=404))
    ctx.http.add(f"{AIS}/vessels", resp([{**ship, "imo": 0, "mmsi": 1}, 5, ship]))
    r = await run_module(Vessel, ctx, IMO)
    assert r.values("vessel") == {"230000000"} and r.values("geo") == {"60.150000,24.950000"}
    assert r.rels("mentions") == {("vessel:imo:9074729", "vessel:230000000")} and not r.logs
    ctx.http.add(f"{AIS}/locations", resp(EMPTY), params={"mmsi": "230000001"})
    ctx.http.add(f"{AIS}/vessels", resp([ship, {**ship, "mmsi": 230000001}]))
    r = await run_module(Vessel, ctx, IMO)
    assert len(r.values("vessel")) == 2 and "2 ships report" in said(r)
    ctx.http.add(f"{AIS}/vessels", resp([]))
    r = await run_module(Vessel, ctx, IMO)
    assert not r.entities and "Baltic" in said(r) and "does not mean" in said(r)


async def test_engine_client_asks_for_gzip():
    """Digitraffic answers 406 without it, and modules may not set the header themselves."""
    client = object.__new__(PolicyHttpClient)
    client._shared = SimpleNamespace(config=SimpleNamespace(user_agent="x"))
    assert "gzip" in client._headers(None)["Accept-Encoding"]


async def test_vessel_failures():
    loc, static = load("digitraffic_location"), load("digitraffic_vessel")
    other = copy.deepcopy(loc)
    other["features"][0]["mmsi"] = 1
    for bad, code in ((resp(b"", status=406), "error"), (resp(b"", status=429), "rate_limited"),
                      (resp({}, status=404), "error"), (resp({"x": 1}), "error"), (resp(other), "error")):
        with pytest.raises(ModuleError) as err:
            await run_module(Vessel, ship_ctx(bad, resp(static)), SHIP)
        assert err.value.code == code
    with pytest.raises(ModuleError, match="not about this ship"):
        await run_module(Vessel, ship_ctx(resp(loc), resp({**static, "mmsi": 1})), SHIP)
    ctx = FakeContext(Vessel)
    ctx.http.add(f"{AIS}/vessels", resp({}, status=404))
    with pytest.raises(ModuleError):
        await run_module(Vessel, ctx, IMO)


async def test_vessel_bad_position():
    loc = load("digitraffic_location")
    f = loc["features"][0]
    f["geometry"]["coordinates"] = [181, 91]            # AIS for "not available"
    r = await run_module(Vessel, ship_ctx(resp(loc), resp({}, status=404)), SHIP)
    assert not r.entities
    f["geometry"]["coordinates"] = [24.95, 60.15]
    f["properties"] = {"timestampExternal": "x"}
    r = await run_module(Vessel, ship_ctx(resp(loc), resp({}, status=404)), SHIP)
    assert "time" not in r.get("geo", "60.150000,24.950000").attrs and "no usable time" in said(r)


# ------------------------------------------------------------------ satellite
def test_scene_query():
    q = build_query(37.566512, 126.978345, datetime(2026, 6, 30, tzinfo=UTC), 30)
    assert q["datetime"] == "2026-05-31T00:00:00Z/2026-06-30T00:00:00Z"
    assert q["intersects"]["coordinates"] == [126.98, 37.57]        # lon, lat; rounded


async def scenes(body, status=200, **conf):
    ctx = FakeContext(SatelliteScenes, settings={"modules": {"media.satellite_scenes": conf}})
    ctx.http.add(SEARCH, resp(body, status=status))
    return ctx, await run_module(SatelliteScenes, ctx, PLACE)


async def test_scenes():
    ctx, r = await scenes(load("earthsearch_scenes"))
    urls = [e for e in r.entities if e.type == "url"]
    assert [u.attrs["date"][:10] for u in urls] == ["2026-06-11", "2026-06-08", "2026-06-03"]
    clear = urls[2]
    assert clear.value.endswith("/thumbnail.jpg") and clear.attrs["cloud_cover_percent"] == 3.1
    assert clear.attrs["attribution"] == "Copernicus Sentinel data 2026"
    assert urls[1].value.endswith("/items/S2B_52SCG_20260608_0_L2A")            # s3:// is not a link
    assert "cloud_cover_percent" not in urls[0].attrs
    assert r.get("geo", PLACE.value).attrs["satellite_scenes"]["found"] == 3
    assert len(r.rels("mentions")) == 3 and "37.566512" not in str(ctx.http.calls)


async def test_scenes_keeps_the_clearest():
    _, r = await scenes(load("earthsearch_scenes"), max_scenes=1)
    assert [e.attrs["cloud_cover_percent"] for e in r.entities if e.type == "url"] == [3.1]
    assert "3 scenes" in said(r)


async def test_scenes_none_and_failures():
    _, r = await scenes(EMPTY)
    assert not r.entities and "no Sentinel-2 scene" in said(r)
    for body, status, code in ((b"", 429, "rate_limited"), (b"", 502, "error"), ({}, 200, "error"),
                               ({"features": [{"id": 1}]}, 200, "error")):
        with pytest.raises(ModuleError) as err:
            await scenes(body, status)
        assert err.value.code == code


# ------------------------------------------------------------------ links and texts
async def test_field_links_for_aircraft_and_vessel():
    async def links(e):
        return (await run_module(FieldLinks, FakeContext(FieldLinks), e)).entities[0].attrs["field_links"]

    got = await links(PLANE)
    assert got["aircraft"]["links"] == {"adsbexchange": "https://globe.adsbexchange.com/?icao=461e1a"}
    got = await links(Entity("aircraft", "a00001", attrs={"registration": "N1"}))
    assert "faa_registry" in got["aircraft"]["open_and_search"]
    assert got["aircraft"]["links"]["adsbexchange_registration"].endswith("?reg=N1")
    for e in (SHIP, IMO):
        got = await links(e)
        assert set(got) == {"vessels"} and "marinetraffic" in got["vessels"]["open_and_search"]


@pytest.mark.parametrize("m", [Aircraft, Vessel, SatelliteScenes])
def test_metadata(m):
    i = m.info()
    assert i["title_ko"] and i["description_ko"] and i["level"] == "passive" and len(i["hosts"]) == 1
    assert not m.resolves_target
