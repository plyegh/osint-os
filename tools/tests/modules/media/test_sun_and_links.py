"""media.sun against published values, and the link packs."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from conftest import FakeContext, run_module

from osint_os.core.entities import Entity
from osint_os.core.module import ModuleError
from osint_os.modules.media.link_packs import LINKS, SITES, FieldLinks, KoreaLinks, build, imo_valid, kinds
from osint_os.modules.media.links import geo_links
from osint_os.modules.media.sun import SunPosition, _day, parse_when, shadow, solar_noon, sun_position


def test_nrel_worked_example():
    # NREL/TP-560-34302 (Reda, Andreas), table A5.1: zenith 50.11162, azimuth 194.34024
    when = datetime(2003, 10, 17, 12, 30, 30, tzinfo=timezone(timedelta(hours=-7)))
    az, el = sun_position(39.742476, -105.1786, when)
    assert abs(az - 194.34024) < 0.05 and abs((90 - el) - 50.11162) < 0.05


def test_meeus_example_and_solstice():
    # Meeus, Astronomical Algorithms, example 25.a: 1992-10-13 0h TD, declination -7.78507
    assert abs(_day(datetime(1992, 10, 13, tzinfo=UTC))[0] + 7.78507) < 0.01
    # June solstice noon on the Tropic of Cancer: the sun is overhead
    noon = solar_noon(0.0, datetime(2024, 6, 20, tzinfo=UTC))
    assert sun_position(23.436, 0.0, noon)[1] > 89.9


def test_shadow_geometry():
    s = shadow(39.742476, -105.1786, datetime(2003, 10, 17, 19, 30, 30, tzinfo=UTC))
    assert s["shadow_azimuth_deg"] == pytest.approx(14.3, abs=0.2)
    assert s["shadow_ratio"] == pytest.approx(1.2, abs=0.02)
    night = shadow(37.5665, 126.978, datetime(2024, 6, 1, 15, tzinfo=UTC))
    assert night["elevation_deg"] < 0 and "shadow_ratio" not in night


def test_parse_when():
    assert parse_when("2024:06:01 12:00:00+09:00") == (
        datetime(2024, 6, 1, 12, tzinfo=timezone(timedelta(hours=9))), True)
    assert parse_when("2024:06:01 12:00:00")[1] is False
    assert parse_when("2024:06:01 12:00:00", utc=True)[1] is True
    for bad in ("", "x", None, 5, "2024-13-01", "2024-02-30T00:00Z", "2024-01-01T00:00+99:00", "1" * 100_000):
        assert parse_when(bad) is None


async def test_sun_module():
    e = Entity("geo", "37.566500,126.978000")
    e.attrs["time"] = "2024:06:01 12:00:00+09:00"
    r = await run_module(SunPosition, FakeContext(SunPosition), e)
    sun = r.entities[0].attrs["sun"]
    assert sun["date"] == "2024-06-01" and len(sun["hours"]) == 24 and sun["at"]["utc"].endswith("03:00:00Z")
    assert max(sun["hours"], key=lambda h: h["elevation_deg"])["elevation_deg"] <= \
        sun["solar_noon"]["elevation_deg"]
    e.attrs = {}
    r = await run_module(SunPosition, FakeContext(SunPosition), e)
    assert "today" in r.logs[0].message
    e.attrs = {"date": "1500-01-01"}
    with pytest.raises(ModuleError, match="1900"):
        await run_module(SunPosition, FakeContext(SunPosition), e)


def test_sun_never_fails_on_extreme_positions():
    for lat in (-90, -66.6, 0, 66.6, 90):
        for lon in (-180, 0, 180):
            for month in range(1, 13):
                for hour in range(0, 24, 3):
                    shadow(lat, lon, datetime(2024, month, 21, hour, tzinfo=UTC))


# ------------------------------------------------------------------ links
def test_kinds():
    assert imo_valid("9074729") and not imo_valid("9074728") and not imo_valid("１234567")
    assert kinds(Entity("keyword", "HL7611"))["registration"] == "HL7611"
    assert kinds(Entity("keyword", "71be11")).get("icao") == "71be11"
    assert "icao" not in kinds(Entity("keyword", "facade"))
    assert kinds(Entity("keyword", "IMO 9074729"))["imo"] == "9074729"
    assert kinds(Entity("keyword", "440123456"))["mmsi"] == "440123456"
    assert set(kinds(Entity("person", "HL7611"))) == {"text"}


async def test_korea_links_escape_the_value():
    r = await run_module(KoreaLinks, FakeContext(KoreaLinks), Entity("organization", "삼성 & {q} #x"))
    links = r.entities[0].attrs["korea_links"]["links"]
    assert links["naver"].endswith("query=%EC%82%BC%EC%84%B1%20%26%20%7Bq%7D%20%23x")
    assert "kakaomap" not in links and not r.values("url")
    r = await run_module(KoreaLinks, FakeContext(KoreaLinks), Entity("geo", "37.566500,126.978000"))
    entry = r.entities[0].attrs["korea_links"]
    assert entry["links"]["kakaomap"] == "https://map.kakao.com/link/map/37.566500,126.978000"
    assert entry["open_and_search"] == {"naver_map": "https://map.naver.com/"}


async def test_field_links():
    r = await run_module(FieldLinks, FakeContext(FieldLinks), Entity("url", "https://example.org/a?b=1"))
    got = r.entities[0].attrs["field_links"]
    assert set(got) == {"web_archives"}
    assert got["web_archives"]["links"]["wayback"] == "https://web.archive.org/*/https://example.org/a?b=1"
    assert "adsbexchange" in build(Entity("keyword", "71be11"), ("aircraft",))["aircraft"]["links"]


def test_tables():
    assert LINKS.keys() == SITES.keys()
    urls = [u for pack in (LINKS, SITES) for d in pack.values() for _, u in d.values()]
    assert urls and all(u.startswith("https://") for u in urls)
    assert not any("archive.today" in u or "archive.ph" in u or "archive.is" in u for u in urls)


def test_no_closed_satellite_viewer():
    links = geo_links(37.5665, 126.978)
    assert links["copernicus_browser"] == \
        "https://browser.dataspace.copernicus.eu/?zoom=14&lat=37.566500&lng=126.978000"
    assert not any("eo-browser" in u for u in links.values())
