#!/usr/bin/env python3
"""Make osint_os/data/places.bin, the towns that core/places.py names (dev only, not shipped).

    python3 -I tools/scripts/make_places.py DIR    # DIR holds the two files of SOURCES

Two packages of PyPI are read as archives; nothing in them is installed or run:
* reverse_geocoder 1.5.1: rg_cities1000.csv, places of the world with more than 1,000 people, of April 2015;
* geonamescache 3.0.2: the places of South Korea out of its cities1000.json, of July 2026, with Korean names.
  They replace the Korean rows of the first, which are half as many, some with Japanese readings of the names.
Both hold data of GeoNames, https://www.geonames.org/, CC BY 4.0. Changed here: coordinates rounded to three
decimals (100 m), second-level regions left out, Korean names chosen (KO), Korean regions named as of 2026.

The file: b"OPL1", the length of the head (4 bytes), the head, blocks. Head and blocks are zlib. The head is
JSON: {regions: [[country, region, Korean name or ""]], bands: [bytes of the block of each degree of latitude
from -90]}. A block: four columns with a form feed between them, one line for each place, from west to east:
latitude and longitude in thousandths of a degree (longitude as the step from the line before), number of the
region, name (and after a tab the Korean one). The same input gives the same rows; another zlib may pack them
in another way.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import sys
import tarfile
import unicodedata
import zipfile
import zlib
from pathlib import Path

WORLD = "reverse_geocoder-1.5.1.tar.gz"
KOREA = "geonamescache-3.0.2-py3-none-any.whl"
SOURCES = {WORLD: "2a2e781b5f69376d922b78fe8978f1350c84fce0ddb07e02c834ecf98b57c75c",
           KOREA: "b830e8942f2d58c7e68782dcf4dff2ffe8c4104a35ee881ed1ad4023cefcdba4"}
CSV_SHA256 = "1de56dc32b0308c6094d5d833441c8ca25827f24e9a6a4cc144223ab5f9b65bf"
OUT = Path(__file__).resolve().parents[1] / "osint_os" / "data" / "places.bin"

# number that GeoNames gives a region of South Korea -> official names of 2026
REGIONS = {
    "01": ("Jeju", "제주특별자치도"), "03": ("Jeonbuk State", "전북특별자치도"),
    "05": ("Chungcheongbuk-do", "충청북도"), "06": ("Gangwon State", "강원특별자치도"),
    "10": ("Busan", "부산광역시"), "11": ("Seoul", "서울특별시"), "12": ("Incheon", "인천광역시"),
    "13": ("Gyeonggi-do", "경기도"), "14": ("Gyeongsangbuk-do", "경상북도"), "15": ("Daegu", "대구광역시"),
    "16": ("Jeollanam-do", "전라남도"), "17": ("Chungcheongnam-do", "충청남도"),
    "18": ("Gwangju", "광주광역시"),
    "19": ("Daejeon", "대전광역시"), "20": ("Gyeongsangnam-do", "경상남도"), "21": ("Ulsan", "울산광역시"),
    "22": ("Sejong", "세종특별자치시"),
}
# Set by hand, name in GeoNames -> (today's romanisation, Korean name or "" to take that of GeoNames): old or
# Japanese spellings, and places whose Korean name GeoNames lacks or has wrong. Checked by position and by the
# other spellings that GeoNames gives. Two Korean places have none here (Namsa, Sanji): not certain enough.
KO = {
    "Neietsu": ("Yeongwol", ""), "Eisen": ("Yeongcheon", "영천"), "Yangp'yong": ("Yangpyeong", ""),
    "Tallang-dong": ("Nohyeong-dong", "노형동"), "Tangjin": ("Dangjin", ""), "Taesal-li": ("Daesan-ri", ""),
    "Seoul": ("Seoul", "서울"), "T'aebaek": ("Taebaek", ""), "Jenzan": ("Seonsan", ""),
    "Sintansin": ("Sintanjin", ""),
    "Santyoku": ("Samcheok", ""), "Buan": ("Buan", "부안"), "Beobwon": ("Beobwon", ""),
    "Kosong": ("Goseong", ""), "Nangen": ("Namwon", "남원"), "Munsan": ("Munsan", "문산"),
    "Muan": ("Muan", "무안"), "Kwangyang": ("Gwangyang", "광양"), "Kurye": ("Gurye", ""),
    "Kunwi": ("Gunwi", ""), "Kinzan": ("Geumsan", ""), "Kyosai": ("Geoje", "거제"), "Koesan": ("Goesan", ""),
    "Koch'ang": ("Gochang", ""), "Kimje": ("Gimje", "김제"), "Kimhae": ("Gimhae", ""),
    "Hongch'on": ("Hongcheon", ""), "Hayang": ("Hayang", "하양"), "Jungpyong": ("Jeungpyeong", "증평"),
    "Tongyeong": ("Tongyeong", "통영"), "Chinju": ("Jinju", ""), "Chinch'on": ("Jincheon", ""),
    "Changsu": ("Jangsu", ""), "Ara-dong": ("Ara-dong", "아라동"), "Gaigeturi": ("Aewol", "애월"),
    "Sinhyeon": ("Sinhyeon", "신현"), "Ponggae-dong": ("Bonggae-dong", "봉개동"), "Yonmu": ("Yeonmu", "연무"),
    "Donghae": ("Donghae", "동해"), "Pubal": ("Bubal", "부발"), "Hwado": ("Hwado", "화도"),
    "Ungsang": ("Ungsang", "웅상"), "Naeso": ("Naeseo", "내서"), "Hwawon": ("Hwawon", "화원"),
    "Ido-dong": ("Ido-dong", "이도동"), "Ora-dong": ("Ora-dong", "오라동"),
    "Seogwipo": ("Seogwipo", "서귀포"),
    "Tongjin": ("Tongjin", "통진"), "Bupyeong": ("Bupyeong", "부평"), "Dodong-ri": ("Dodong-ri", "도동리"),
}


def checked(path: Path) -> bytes:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != SOURCES[path.name]:
        raise SystemExit(f"{path}: wrong SHA-256")
    return data


def world(folder: Path) -> list[tuple[float, float, str, str, str, str]]:
    """(lat, lon, name, Korean name, country, region) of every place outside South Korea."""
    with tarfile.open(fileobj=io.BytesIO(checked(folder / WORLD))) as tar:
        member = tar.extractfile("reverse_geocoder-1.5.1/reverse_geocoder/rg_cities1000.csv")
        data = member.read() if member else b""
    if hashlib.sha256(data).hexdigest() != CSV_SHA256:
        raise SystemExit("rg_cities1000.csv: wrong SHA-256")
    return [(float(r["lat"]), float(r["lon"]), r["name"], "", r["cc"], r["admin1"])
            for r in csv.DictReader(io.StringIO(data.decode())) if r["cc"] != "KR" and r["name"]]


def korea(folder: Path) -> list[tuple[float, float, str, str, str, str]]:
    with zipfile.ZipFile(io.BytesIO(checked(folder / KOREA))) as wheel:
        data = wheel.read("geonamescache/data/cities1000.json")
    out, used = [], set()
    # the rows are flat; reading only these needs a tenth of the memory
    for m in re.findall(rb'\{[^{}]*"countrycode": "KR"[^{}]*\}', data):
        r = json.loads(m)
        name = unicodedata.normalize("NFKD", r["name"].replace("’", "'"))
        name = "".join(c for c in name if not unicodedata.combining(c))
        name = re.sub(r"(?<=\w\w\w)(-si|-gun| gun| City)$", "", name)
        hangul = sorted((a for a in r["alternatenames"] if re.fullmatch("[가-힣]+", a)), key=len)
        ko = re.sub("(?<=..)[시군]$", "", hangul[0]) if hangul else ""
        if name in KO:
            used.add(name)
            name, ours = KO[name]
            ko = ours or ko
        out.append((r["latitude"], r["longitude"], name, ko, "KR", r["admin1code"]))
    if left := KO.keys() - used:
        raise SystemExit(f"not in the data: {sorted(left)}")
    return out


def main() -> None:
    folder = Path(sys.argv[1])
    bands: list[set[tuple[int, int, int, str]]] = [set() for _ in range(180)]
    rows = world(folder) + korea(folder)
    keys = [(cc, *(REGIONS[admin] if cc == "KR" else (admin, ""))) for *_, cc, admin in rows]
    regions = {k: n for n, k in enumerate(sorted(set(keys)))}
    for (lat, lon, name, ko, *_), key in zip(rows, keys, strict=True):
        if not (-90 <= lat <= 90 and -180 <= lon <= 180 and re.fullmatch(r"[A-Z]{2}", key[0])
                and name and not re.search(r"[\x00-\x1f\x7f]", name + ko + "".join(key))):
            raise SystemExit(f"unusable row: {lat}, {lon}, {name!r}, {key}")
        la, name = round(lat * 1000), f"{name}\t{ko}" if ko else name
        bands[min(179, la // 1000 + 90)].add((round(lon * 1000), la, regions[key], name))
    blocks = []
    for band in bands:
        lines, before, columns = sorted(band), 0, ([], [], [], [])
        for lon, la, region, name in lines:
            for column, v in zip(columns, (la, lon - before, region, name), strict=True):
                column.append(str(v))
            before = lon
        blocks.append(zlib.compress("\f".join("\n".join(c) for c in columns).encode(), 9) if lines else b"")
    head = zlib.compress(json.dumps({"regions": list(regions), "bands": [len(b) for b in blocks]},
                                    ensure_ascii=False, separators=(",", ":")).encode(), 9)
    data = b"OPL1" + len(head).to_bytes(4, "big") + head + b"".join(blocks)
    OUT.write_bytes(data)
    print(f"{sum(map(len, bands))} places, {len(regions)} regions, {len(data)} bytes, "
          f"sha256 {hashlib.sha256(data).hexdigest()} (goes into core/places.py and deps.lock.md)")


if __name__ == "__main__":
    main()
