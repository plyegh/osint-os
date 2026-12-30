"""The nearest town: from the list in this system, never "in", honest where it is far or near a border."""
from __future__ import annotations

import gc
import hashlib
import json
import math
import socket
import time
import zlib
from pathlib import Path

import pytest

from osint_os import api, cli
from osint_os.core import places
from osint_os.core.case import Case
from osint_os.core.entities import Entity
from osint_os.core.places import near, near_value, words

PLACE = "35.8242,127.1480"
TREE = Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a, **_k):
        raise AssertionError("a position must not leave this computer")
    monkeypatch.setattr(socket.socket, "connect", refuse)


@pytest.fixture
def fresh():
    def clear() -> None:
        places._head.cache_clear()
        places._band.cache_clear()
    clear()
    yield clear
    clear()


def _list(path: Path, towns: list[tuple[float, float, str, str]], **head) -> Path:
    """A small list in the form of places.bin: (lat, lon, country, name)."""
    codes = sorted({t[2] for t in towns})
    blocks = []
    for n in range(180):
        rows = sorted((round(lon * 1000), round(lat * 1000), codes.index(cc), name)
                      for lat, lon, cc, name in towns if min(179, math.floor(lat) + 90) == n)
        steps = [b[0] - a[0] for a, b in zip([(0,), *rows], rows, strict=False)]
        text = "\f".join("\n".join(map(str, c)) for c in (
            [r[1] for r in rows], steps, [r[2] for r in rows], [r[3] for r in rows]))
        blocks.append(zlib.compress(text.encode()) if rows else b"")
    h = zlib.compress(json.dumps({"regions": [[c, f"Region {c}", ""] for c in codes],
                                  "bands": [len(b) for b in blocks]} | head).encode())
    path.write_bytes(b"OPL1" + len(h).to_bytes(4, "big") + h + b"".join(blocks))
    return path


def _use(monkeypatch: pytest.MonkeyPatch, path: Path) -> None:
    """``path`` as the list that belongs to this version."""
    monkeypatch.setattr(places, "FILE", path)
    if path.is_file():
        monkeypatch.setattr(places, "SHA256", hashlib.sha256(path.read_bytes()).hexdigest())


def test_the_file_is_the_recorded_one() -> None:
    data = places.FILE.read_bytes()
    assert len(data) < 2_000_000 and places.SHA256 == hashlib.sha256(data).hexdigest()
    for file, text in (("docs/security/deps.lock.md", hashlib.sha256(data).hexdigest()),
                       ("installer/licences/third-party-data.txt", "geonames.org"),
                       ("tools/pyproject.toml", '"data/*.bin"')):
        assert text in (TREE / file).read_text(encoding="utf-8"), file


def test_every_row_can_be_read(fresh) -> None:
    regions, bands = places._head(places.FILE)
    count = 0
    for n in range(180):
        for la, lo, region, name in places._band(places.FILE, n):
            assert n - 90 <= la / 1000 <= n - 89 and -180_000 <= lo <= 180_000 and name.strip()
            assert 0 <= region < len(regions)
            count += 1
    assert count == 144_665 and len(bands) == 180


def test_a_photo_of_jeonju() -> None:
    n = near(35.8242, 127.1480)
    assert (n["name"], n["name_ko"], n["region"], n["region_ko"], n["country"]) \
        == ("Jeonju", "전주", "Jeonbuk State", "전북특별자치도", "KR")
    assert n["km"] < 1 and "direction" not in n and "country_unclear" not in n
    assert "say near, not in" in n["note"]
    assert words(n) == "near Jeonju (Jeonbuk State, KR), less than 1 km from its centre"
    assert words(n, ko=True) == "전주(전북특별자치도, KR) 중심에서 1 km 이내"
    assert near_value("35.824200,127.148000") == n


@pytest.mark.parametrize(("lat", "lon", "name", "ko"), [
    (37.184, 128.468, "Yeongwol", "영월"), (34.850, 128.589, "Geoje", "거제"),
    (35.968, 128.931, "Yeongcheon", "영천"), (37.566, 126.978, "Seoul", "서울"),
    (37.495, 130.904, "Dodong-ri", "도동리"), (34.845, 128.433, "Tongyeong", "통영"),
])
def test_korean_names_are_those_of_today(lat: float, lon: float, name: str, ko: str) -> None:
    n = near(lat, lon)
    assert (n["name"], n["name_ko"], n["country"]) == (name, ko, "KR")


def test_far_from_every_town_says_so() -> None:
    for at in ((0, 0), (90, 0), (90, -180), (-90, 180), (-90.0, 12.5), (37.24, 131.87), (45, -40),
               (80, 179.999)):
        n = near(*at)
        assert n["none_within_km"] == 50 and "name" not in n, at
    assert words(n) == "no known town within 50 km" and "50 km" in words(n, ko=True)


def test_near_a_border_both_countries_are_named() -> None:
    n = near(48.58, 7.80)               # at the Rhine
    assert n["country_unclear"] and {n["country"], n["also"][0]["country"]} == {"DE", "FR"}
    assert "the country is not certain" in words(n) and "국경" in words(n, ko=True)
    n = near(37.956, 126.677)           # Panmunjom
    assert n["country_unclear"] and {n["country"], n["also"][0]["country"]} == {"KP", "KR"}
    assert "country_unclear" not in near(48.8584, 2.2945)           # Paris
    assert len(near(48.8584, 2.2945)["also"]) == 2


@pytest.mark.parametrize("bad", [
    (91, 0), (-90.001, 0), (0, 180.1), (0, -181), (float("nan"), 0), (0, float("inf")), (True, 0), (None, 0),
    ("1", 2), (10**400, 0)])
def test_wrong_input_gives_nothing(bad) -> None:
    assert near(*bad) is None


@pytest.mark.parametrize("bad", ["", "1", "1,2,3", "x,y", "nan,nan", "95,0", ",", "1e999,0"])
def test_a_text_that_is_no_position_gives_nothing(bad: str) -> None:
    assert near_value(bad) is None


def test_date_line_poles_and_directions(tmp_path, monkeypatch, fresh) -> None:
    _use(monkeypatch, _list(tmp_path / "p", [
        (10.0, 179.95, "AA", "West"), (-89.9, 0.0, "CC", "Southern"), (89.95, 170.0, "DD", "Top"),
        (50.0, 20.0, "BB", "Middle")]))
    n = near(10.0, -179.95)
    assert (n["name"], n["direction"]) == ("West", "e") and 10.8 < n["km"] < 11.1
    assert near(10.0, 180)["name"] == near(10.0, -180)["name"] == "West"
    assert near(-90, 77)["name"] == "Southern" and near(-89.9, 180)["km"] == 22
    assert near(90, 0)["name"] == "Top" and near(89.95, -10)["name"] == "Top"
    ways = {near(50 + a, 20 + b)["direction"] for a in (-.1, 0, .1) for b in (-.155, 0, .155) if a or b}
    assert ways == {"n", "ne", "e", "se", "s", "sw", "w", "nw"}
    assert near(50.1, 20)["direction"] == "n" and near(50, 19.9)["direction"] == "w"


def test_the_quick_look_misses_no_town() -> None:
    """The nearest town is that of a plain search through the neighbouring degrees, also far in the north."""
    def km(a: float, b: float, c: float, d: float) -> float:
        p, q, r = math.radians(a), math.radians(c), math.radians(d - b)
        h = math.sin((q - p) / 2) ** 2 + math.cos(p) * math.cos(q) * math.sin(r / 2) ** 2
        return 2 * 6371.0088 * math.asin(math.sqrt(h))
    for lat, lon in ((69.5, 19.2), (70.98, 25.0), (-54.6, -68.0), (35.999, 127.0), (36.0, 127.0),
                     (-0.01, 34.7), (52.0, -179.9), (-17.0, 179.9), (66.0, -180), (78.0, 14.0)):
        rows = [r for n in range(max(0, int(lat) + 88), int(lat) + 92) for r in places._band(places.FILE, n)]
        best = min(km(lat, lon, r[0] / 1000, r[1] / 1000) for r in rows)
        got = near(lat, lon)
        if best < 50:
            assert got["km"] == pytest.approx(best, abs=0.51), (lat, lon)
        else:
            assert "none_within_km" in got, (lat, lon)


def test_one_question_is_quick_and_the_list_is_not_read_before(fresh) -> None:
    assert not places._head.cache_info().currsize
    took = []
    for lat, lon in ((35.8242, 127.1480), (48.9, 2.3), (45.4, 9.2), (90, 0)):
        fresh()
        gc.disable()        # late in a long test run one collection of everything takes longer than the limit
        try:
            start = time.process_time()
            near(lat, lon)
            took.append(time.process_time() - start)
        finally:
            gc.enable()
    assert max(took) < 0.15, took


@pytest.mark.parametrize("damage", ["missing", "empty", "magic", "cut", "bomb", "head", "bands", "block",
                                    "region", "deep", "far", "number"])
def test_a_damaged_list_gives_no_town_and_no_error(tmp_path, monkeypatch, fresh, damage: str) -> None:
    f = tmp_path / "p"
    towns = [(35.82, 127.15, "KR", "Jeonju")]
    _list(f, towns)
    assert len(good := f.read_bytes()) > 50
    if damage == "missing":
        f.unlink()
    elif damage in ("empty", "magic", "cut"):
        f.write_bytes({"empty": b"", "magic": b"NOPE" + good[4:], "cut": good[:-9]}[damage])
    elif damage == "bomb":
        big = zlib.compress(b" " * (places.MAX_HEAD + 1))
        f.write_bytes(b"OPL1" + len(big).to_bytes(4, "big") + big)
    elif damage == "head":
        f.write_bytes(b"OPL1" + (2**31).to_bytes(4, "big") + good[8:])
    elif damage == "bands":
        _list(f, towns, bands=[1, 2])
    elif damage == "block":
        monkeypatch.setattr(places, "MAX_BLOCK", 5)
    elif damage == "deep":
        head = zlib.compress(b"[" * 200_000)
        f.write_bytes(b"OPL1" + len(head).to_bytes(4, "big") + head)
    elif damage in ("far", "number"):
        long = "9" * (400 if damage == "far" else 5000)
        block = zlib.compress("\f".join(["35820", long, "0", "Jeonju"]).encode())
        bands = [len(block) if n == 125 else 0 for n in range(180)]
        head = zlib.compress(json.dumps({"regions": [["KR", "x", ""]], "bands": bands}).encode())
        f.write_bytes(b"OPL1" + len(head).to_bytes(4, "big") + head + block)
    else:
        _list(f, towns, regions=[])
    _use(monkeypatch, f)
    assert near(35.82, 127.15) is None


def test_a_list_with_another_hash_is_not_used(tmp_path, monkeypatch, fresh) -> None:
    f = _list(tmp_path / "p", [(35.82, 127.15, "KR", "Jeonju")])
    monkeypatch.setattr(places, "FILE", f)
    assert near(35.82, 127.15) is None
    fresh()
    _use(monkeypatch, f)
    assert near(35.82, 127.15)["name"] == "Jeonju"


def test_an_item_has_it_when_read_and_never_in_the_case(tmp_path, cfg, monkeypatch) -> None:
    with Case.create(tmp_path / "cases", "c", config=cfg) as c:
        c.store.upsert_entity(Entity("geo", PLACE, attrs={"near": {"name": "Atlantis"}}))
        c.store.upsert_entity(Entity("domain", "example.com"))
        ent = c.entity("geo:35.824200,127.148000")
        assert ent["near"]["name"] == "Jeonju" and ent["attrs"]["near"] == {"name": "Atlantis"}
        assert "near" not in c.entity("domain:example.com")
        assert "Jeonju" not in json.dumps([c.entities(), c.graph()])
        c.save_report_draft({"appendix": ["values"]})
        for lang, line in (("en", "near Jeonju (Jeonbuk State, KR), less than 1 km"),
                           ("ko", "전주(전북특별자치도, KR) 중심에서 1")):
            text = c.report("html", lang=lang).read_text()
            assert line in text and "GeoNames, CC BY 4.0" in text
        monkeypatch.setattr(places, "FILE", tmp_path / "gone")
        places._head.cache_clear()
        places._band.cache_clear()
        assert "near" not in c.entity("geo:35.824200,127.148000")
    places._head.cache_clear()


def test_typed_coordinates(capsys) -> None:
    [found] = api.detect("35.8242, 127.1480")[:1]
    assert (found["type"], found["value"], found["near"]["name"]) == ("geo", "35.824200,127.148000", "Jeonju")
    assert all("near" not in x for x in api.detect("example.com"))
    assert cli.main(["detect", PLACE]) == 0
    assert "near Jeonju (Jeonbuk State, KR)" in capsys.readouterr().out
