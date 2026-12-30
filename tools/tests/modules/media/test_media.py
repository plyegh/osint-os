"""Offline tests for media modules."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import pytest
from conftest import FakeContext, resp, run_module

import osint_os
from osint_os.core.entities import Entity
from osint_os.core.module import BinResult, ModuleError
from osint_os.modules.media.exif import Exif, extract_gps
from osint_os.modules.media.hashes import FileHashes
from osint_os.modules.media.links import GeoLinks, ReverseImageLinks
from osint_os.modules.media.overpass import Overpass, build_query, haversine_m


def _file_entity(path, type_="file") -> Entity:
    e = Entity(type_, str(path.name))
    e.attrs["path"] = str(path)
    return e


# ------------------------------------------------------------------ hashes
async def test_hashes(tmp_path):
    p = tmp_path / "photo.jpg"
    data = b"\xff\xd8\xff" + b"x" * 3_000_000
    p.write_bytes(data)
    ctx = FakeContext(FileHashes)
    ctx.bins["ffmpeg"] = BinResult(1, b"", b"not a JPEG")       # no picture hash; the others stand
    r = await run_module(FileHashes, ctx, _file_entity(p, "image"))
    assert r.values("hash") == {
        hashlib.md5(data).hexdigest(),
        hashlib.sha1(data).hexdigest(),
        hashlib.sha256(data).hexdigest(),
    }
    assert r.get("image", "photo.jpg").attrs["size"] == len(data)
    assert len(r.rels("derived_from")) == 3
    assert not ctx.http.calls and [c["network"] for c in ctx.bin_calls] == [False]
    assert "dhash" not in r.get("image", "photo.jpg").attrs and ctx.logs[0][0] == "warning"


async def test_hashes_refuses_bad_paths(tmp_path):
    ctx = FakeContext(FileHashes, settings={"modules": {"media.hashes": {"max_bytes": 10}}})
    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * 11)
    with pytest.raises(ModuleError, match="too large"):
        await run_module(FileHashes, ctx, _file_entity(big))
    for bad in ("/proc/self/environ", "/dev/zero", str(tmp_path), str(tmp_path / "missing"), "", None):
        e = Entity("file", "x")
        e.attrs["path"] = bad
        with pytest.raises(ModuleError):
            await run_module(FileHashes, FakeContext(FileHashes), e)
    link = tmp_path / "link"
    link.symlink_to("/proc/self/environ")
    with pytest.raises(ModuleError, match="refusing"):
        await run_module(FileHashes, FakeContext(FileHashes), _file_entity(link))


# ------------------------------------------------------------------ exif
EXIF_JSON = [
    {
        "SourceFile": "input.jpg",
        "ExifTool:ExifToolVersion": 13.55,
        "File:FileType": "JPEG",
        "File:MIMEType": "image/jpeg",
        "EXIF:Make": "Canon",
        "EXIF:Model": "Canon EOS 80D",
        "EXIF:Software": "Adobe Photoshop 25.0 (Windows)",
        "EXIF:DateTimeOriginal": "2023:06:01 12:00:00",
        "EXIF:SerialNumber": "123456789012",
        "EXIF:Artist": "J. Doe <script>",
        "EXIF:GPSLatitudeRef": "S",
        "EXIF:GPSLatitude": 33.856159,
        "EXIF:GPSLongitudeRef": "E",
        "EXIF:GPSLongitude": 151.215256,
        "EXIF:GPSAltitude": 12.5,
        "Composite:GPSLatitude": -33.856159,
        "Composite:GPSLongitude": 151.215256,
        "MakerNotes:Nested": {"a": [1, 2]},
    }
]


async def test_exif(tmp_path):
    p = tmp_path / "IMG_0001.JPG"
    p.write_bytes(b"\xff\xd8\xff\xe0fakejpeg")
    ctx = FakeContext(Exif)
    ctx.bins["exiftool"] = BinResult(0, json.dumps(EXIF_JSON).encode(), b"")
    ent = _file_entity(p, "image")
    r = await run_module(Exif, ctx, ent)
    call = ctx.bin_calls[0]
    assert call["network"] is False
    assert call["argv"][-1] == "input.jpg" and call["workdir_files"] == {"input.jpg": p.read_bytes()}
    assert str(p) not in " ".join(call["argv"])
    assert r.values("geo") == {"-33.856159,151.215256"}
    assert (ent.id, "geo:-33.856159,151.215256") in r.rels("located_at")
    meta = r.get("image", "IMG_0001.JPG").attrs["exif"]
    assert meta["Make"] == "Canon" and meta["SerialNumber"] == "123456789012" and "Nested" not in meta
    assert len(r.evidence) == 1


def test_extract_gps_variants():
    assert extract_gps(
        {
            "EXIF:GPSLatitude": 10.5,
            "EXIF:GPSLatitudeRef": "N",
            "EXIF:GPSLongitude": "20.25",
            "EXIF:GPSLongitudeRef": "W",
        }
    ) == (10.5, -20.25)
    assert extract_gps({"XMP:GPSLatitude": 1.0, "XMP:GPSLongitude": 2.0}) == (1.0, 2.0)
    assert extract_gps({"Composite:GPSLatitude": 91, "Composite:GPSLongitude": 0}) is None
    assert extract_gps({"Composite:GPSLatitude": "nan", "Composite:GPSLongitude": "inf"}) is None
    assert extract_gps({"Composite:GPSLatitude": True, "Composite:GPSLongitude": [1]}) is None
    assert extract_gps({}) is None


async def test_exiftool_only_reads(tmp_path):
    """CVE-2026-151084 needs the copying of tags or the option Struct (docs/security/exceptions.md): the only
    call in the engine has neither, whatever the file is called."""
    f = tmp_path / "-tagsFromFile x.jpg"
    f.write_bytes(b"\xff\xd8\xff")
    ctx = FakeContext(Exif)
    ctx.bins["exiftool"] = BinResult(0, b"[{}]", b"")
    await run_module(Exif, ctx, _file_entity(f, "image"))
    assert [c["argv"] for c in ctx.bin_calls] == [
        ["exiftool", "-json", "-n", "-G", "-api", "largefilesupport=1", "input.jpg"]]
    engine = Path(osint_os.__file__).parent
    texts = {x.name: x.read_text("utf-8") for x in engine.rglob("*.py")}
    calls = r"""["'](?:/usr/bin/)?exiftool["'],\s*["'*]"""
    options = r"""(?i)["']-(?:struct|tagsfrom(?:file)?)\b"""
    assert [n for n, t in texts.items() if re.search(calls, t)] == ["exif.py"]
    assert not [n for n, t in texts.items() if re.search(options, t)]


async def test_exif_hostile_outputs(tmp_path):
    p = tmp_path / "x.weird-ext!!"
    p.write_bytes(b"data")
    for out, match in (
        (b"", "no output"),
        (b"{not json", "not valid JSON"),
        (b'{"a":1}', "shape"),
        (b"[" * 100_000, "not valid JSON"),
    ):
        ctx = FakeContext(Exif)
        ctx.bins["exiftool"] = BinResult(1, out, b"")
        with pytest.raises(ModuleError, match=match):
            await run_module(Exif, ctx, _file_entity(p))
        assert ctx.bin_calls[0]["argv"][-1] == "input"  # unsafe suffix dropped
    ctx = FakeContext(Exif)
    ctx.bins["exiftool"] = BinResult(0, b'[{"SourceFile":"input","ExifTool:Error":"Unknown file type"}]', b"")
    r = await run_module(Exif, ctx, _file_entity(p))
    assert any("Unknown file type" in log.message for log in r.logs) and not r.values("geo")


# ------------------------------------------------------------------ links
async def test_reverse_image_links():
    ctx = FakeContext(ReverseImageLinks)
    ent = Entity("url", "https://example.com/a b.jpg?x=1&y=2")
    r = await run_module(ReverseImageLinks, ctx, ent)
    links = r.get("url", ent.value).attrs["reverse_image_links"]
    assert set(links) == {"google_lens", "bing_visual_search", "yandex_images", "tineye"}
    q = parse_qs(urlsplit(links["tineye"]).query)
    assert q["url"] == [ent.value]  # fully encoded, round-trips
    assert not ctx.http.calls

    local = Entity("image", "holiday.jpg")
    local.attrs["path"] = "/tmp/holiday.jpg"
    r = await run_module(ReverseImageLinks, FakeContext(ReverseImageLinks), local)
    assert "never uploads" in r.get("image", "holiday.jpg").attrs["reverse_image_links"]["note"]


async def test_geo_links():
    ctx = FakeContext(GeoLinks)
    ent = Entity("geo", "48.858370, 2.294481")
    r = await run_module(GeoLinks, ctx, ent)
    links = r.get("geo", ent.value).attrs["map_links"]
    assert len(links) == 8
    assert links["openstreetmap"].startswith("https://www.openstreetmap.org/?mlat=48.858370&mlon=2.294481")
    assert "ll=2.294481,48.858370" in links["yandex_maps"]
    assert "around:250,48.858370,2.294481" in unquote(links["overpass_turbo"])
    assert all(u.startswith("https://") for u in links.values()) and not ctx.http.calls


# ------------------------------------------------------------------ overpass
def test_build_query_and_distance():
    q = build_query(48.85837, 2.294481, 150, 50)
    assert q.startswith("[out:json][timeout:25];") and "around:150,48.858370,2.294481" in q
    assert q.endswith("out center qt 50;")
    assert 1100 < haversine_m((48.85837, 2.294481), (48.86, 2.31)) < 1200


async def test_overpass():
    ctx = FakeContext(Overpass, settings={"modules": {"media.overpass": {"radius_m": 5000}}})
    body = {
        "version": 0.6,
        "elements": [
            {
                "type": "way",
                "id": 5013364,
                "center": {"lat": 48.8582603, "lon": 2.2944991},
                "tags": {
                    "name": "Tour Eiffel",
                    "tourism": "attraction",
                    "wikidata": "Q243",
                    "evil": "x" * 5000,
                },
            },
            {
                "type": "node",
                "id": 1,
                "lat": 48.8590,
                "lon": 2.2930,
                "tags": {"name": "Café", "amenity": "cafe"},
            },
            {"type": "node", "id": 2, "lat": 48.86, "lon": 2.29, "tags": {"amenity": "bench"}},
            {"type": "node", "id": "3", "lat": 48.86, "lon": 2.29, "tags": {"name": "bad id"}},
            {"type": "node", "id": 4, "lat": 999, "lon": 2.29, "tags": {"name": "bad lat"}},
            "junk",
        ],
    }
    ctx.http.add("https://overpass-api.de/api/interpreter", resp(body))
    ent = Entity("geo", "48.858370,2.294481")
    r = await run_module(Overpass, ctx, ent)
    names = {e.attrs["name"] for e in r.entities if e.type == "geo"}
    assert names == {"Tour Eiffel", "Café"}
    assert "around:1000," in ctx.http.calls[0][2]["data"]  # radius clamped to 1000 m
    eiffel = next(e for e in r.entities if e.attrs.get("name") == "Tour Eiffel")
    assert (
        eiffel.attrs["osm_url"] == "https://www.openstreetmap.org/way/5013364"
        and "evil" not in eiffel.attrs["tags"]
    )
    assert eiffel.attrs["attribution"] == "© OpenStreetMap contributors, ODbL 1.0"
    dists = [x.attrs["distance_m"] for x in r.relations]
    assert dists == sorted(dists) and dists[0] < 20


async def test_overpass_errors():
    ent = Entity("geo", "0,0")
    for route, match in (
        (resp("rate_limited", status=429), "rate limited"),
        (resp({"remark": "runtime error: timeout"}), "unexpected"),
        (resp("<html>"), "not valid JSON"),
    ):
        ctx = FakeContext(Overpass)
        ctx.http.add("https://overpass-api.de/api/interpreter", route)
        with pytest.raises(ModuleError, match=match):
            await run_module(Overpass, ctx, ent)
