# ruff: noqa: E501 - tables of values
from __future__ import annotations

import csv
import io
import json
import re
import time
import uuid
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest

from osint_os import cli
from osint_os.core.case import Case
from osint_os.core.entities import Entity, Relation
from osint_os.core.export_formats import FORMATS, TLP, csv_cell

NS = "{http://graphml.graphdrawing.org/xmlns}"
UUID5 = re.compile(r"[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")


@pytest.fixture
def case(tmp_path: Path, cfg):
    with Case.create(tmp_path / "cases", "c", config=cfg) as c:
        yield c


def fill(c: Case) -> None:
    sha = "a" * 64
    for t, v, attrs in (
            ("domain", "example.com", {}), ("ip", "192.0.2.1", {}), ("ip", "2001:db8::1", {}),
            ("netblock", "192.0.2.0/24", {}), ("asn", "AS64500", {}), ("url", "https://example.com/a?b=<c>&d", {}),
            ("email", "a@example.com", {}), ("username", "alice", {}),
            ("account", "https://github.com/alice", {"site": "GitHub", "username": "alice"}),
            ("account", "https://no.example/x", {}), ("person", "=HYPERLINK(\"x\")", {}),
            ("organization", "ACME \x01\ud7ff & <b>'\"", {}), ("phone", "+821012345678", {}),
            ("certificate", f"sha256:{sha}", {}), ("certificate", "crt.sh:1", {}), ("technology", "nginx", {}),
            ("file", "사진.jpg", {"sha256": sha, "path": "/home/me/secret/사진.jpg"}),
            ("image", "b.png", {"path": str(c.path / "files" / "b.png"), "note": f"see {c.path}/files/b.png"}),
            ("geo", "37.5,127", {"n": float("nan")}), ("geo", "-33.8,-151.2", {}), ("hash", "d" * 32, {}),
            ("crypto_address", "bc1qxyz", {}), ("keyword", "]]> \u202e x", {}), ("aircraft", "a1b2c3", {}),
            ("vessel", "123456789", {})):
        c.store.upsert_entity(Entity(t, v, attrs=attrs, sources=["m"], first_seen=1700000000.5, last_seen=1700000001))
    c.store.upsert_relation(Relation("image:b.png", "geo:37.500000,127.000000", "located_at", "media.exif", ts=1700000002))
    c.store.upsert_relation(Relation("domain:example.com", "ip:192.0.2.1", "resolves_to", "infra.dns", ts=1700000002))
    c.add_note("domain:example.com", "PRIVATE NOTE", "cli")


@pytest.mark.parametrize("fmt", FORMATS)
def test_private_new_file_without_local_data(case: Case, tmp_path: Path, fmt: str) -> None:
    fill(case)
    out = case.export_data(fmt, tmp_path)
    assert out.name.endswith(FORMATS[fmt][0]) and out.stat().st_mode & 0o777 == 0o600
    data = out.read_bytes()
    if fmt == "csv":
        with zipfile.ZipFile(out) as z:
            data = b"".join(z.read(n) for n in z.namelist())
    text = data.decode()
    for private in ("/home/me", str(case.path), "PRIVATE NOTE", "case.create", "secret"):
        assert private not in text
    with pytest.raises(FileExistsError):
        case.export_data(fmt, out)
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "victim")
    with pytest.raises(FileExistsError):
        case.export_data(fmt, link)
    assert not (tmp_path / "victim").exists() and not list(tmp_path.glob(".tmp-*"))
    assert case.audit()[-1]["params"]["format"] == fmt
    again = case.export_data(fmt, tmp_path / "again")
    assert again.read_bytes() == out.read_bytes()
    with pytest.raises(ValueError):
        case.export_data("exe", tmp_path / "x")


@pytest.mark.parametrize("fmt", FORMATS)
def test_empty_case(case: Case, tmp_path: Path, fmt: str) -> None:
    assert case.export_data(fmt, tmp_path / "x").stat().st_size > 0


@pytest.mark.parametrize(("value", "cell"), [
    ("=1+1", "'=1+1"), ("+821012345678", "'+821012345678"), ("-33.8,151.2", "'-33.8,151.2"), ("@SUM(1)", "'@SUM(1)"),
    ("\t=1", "'\t'=1"), ("\rx", "'\rx"), ("\nx", "'\nx"), ("  =1", "'  =1"), ("\u00a0=1", "'\u00a0=1"),
    ('"=1', "'\"=1"), ("'=1", "''=1"), (" \"' +1", "' \"' +1"), ("\uff1d1", "'\uff1d1"), ("\ufeff=1", "'\ufeff=1"),
    ("a;=1", "a;'=1"), ("a\n =1", "a\n '=1"), ("010-1234-5678", "010-1234-5678"), ("a@b.org", "a@b.org"),
    ("\n=1", "'\n'=1"), (" \r\n+1", "' \r\n'+1"), (";=1", "';'=1"), ("\n;=1", "'\n;'=1"), ("\n\t'=1", "'\n\t''=1"),
    ("a=1", "a=1"), ("'quoted'", "'quoted'"), ("", ""), ("a\x00b\x1b", "a\ufffdb\ufffd")])
def test_csv_cell(value: str, cell: str) -> None:
    assert csv_cell(value) == cell


@pytest.mark.parametrize("text", ["\n" * 1_000_000, "; " * 500_000, " " * 1_000_000 + "x", "'\"" * 500_000])
def test_csv_cell_is_linear(text: str) -> None:
    start = time.monotonic()
    csv_cell(text)
    assert time.monotonic() - start < 5


def test_csv(case: Case, tmp_path: Path) -> None:
    fill(case)
    with zipfile.ZipFile(case.export_data("csv", tmp_path)) as z:
        assert z.namelist() == ["entities.csv", "relations.csv", "changes.csv"]
        ents, rels, changes = (list(csv.DictReader(io.StringIO(z.read(n).decode("utf-8-sig"), newline="")))
                      for n in z.namelist())
    assert len(ents) == 25 and len(rels) == 2
    by_id = {e["id"]: e for e in ents}
    assert by_id["phone:+821012345678"]["value"] == "'+821012345678"
    assert by_id["file:사진.jpg"]["value"] == "사진.jpg"
    assert changes == []
    geo = by_id["geo:-33.800000,-151.200000"]
    assert (float(geo.pop("latitude")), float(geo.pop("longitude"))) == (-33.8, -151.2)     # numbers for a map
    assert by_id["ip:192.0.2.1"]["latitude"] == ""
    assert by_id["account:https://github.com/alice"]["fact: site"] == "GitHub"
    for row in (*ents, *rels):
        assert not any(v.lstrip(" \"'\t")[:1] in "=+-@" and v[0] != "'" for v in row.values() if v)
    assert rels[0]["source"] in by_id and rels[0]["target"] in by_id


def test_changes_have_no_local_path_at_any_depth(case: Case, tmp_path: Path) -> None:
    with case.store.tx() as c:
        for n, attr in enumerate(("path", "info.path", "info.pathology")):
            c.execute("INSERT INTO changes VALUES (?, 1, 'domain:a.org', 'r', 1, 'm', 'changed', 'domain:a.org', ?,"
                      " '\"/home/me\"', '1')", (n + 1, attr))
    with zipfile.ZipFile(case.export_data("csv", tmp_path)) as z:
        text = z.read("changes.csv").decode()
    assert "info.pathology" in text and text.count("/home/me") == 1


def test_facts_are_columns_only_when_they_fit(case: Case, tmp_path: Path) -> None:
    c = case.store
    c.upsert_entity(Entity("domain", "a.org", attrs={
        "rdap": {"registrar": "=cmd()", "n": -5, "deep": {"x": 1}, "ns": ["b", "a"], "path": "/home/me"},
        "links": {"x": "https://e.org/"}, "evidence": "e" * 64, "@x": "1", "ok": True, "long": "x" * 5000}))
    for i in range(40):
        c.upsert_entity(Entity("ip", f"192.0.2.{i}", attrs={"org": "o", f"rare{i}": 1}))
    with zipfile.ZipFile(case.export_data("csv", tmp_path)) as z:
        rows = list(csv.DictReader(io.StringIO(z.read("entities.csv").decode("utf-8-sig"), newline="")))
    facts = [k for k in rows[0] if k.startswith("fact: ")]
    assert len(facts) == 30 and "fact: org" in facts            # the most common ones
    a = next(r for r in rows if r["value"] == "a.org")
    assert "/home/me" not in str(a) and json.loads(a["attributes"])["rdap"]["deep"] == {"x": 1}
    from osint_os.core.export_formats import _facts
    assert _facts(json.loads(a["attributes"])) == {
        "rdap.registrar": "=cmd()", "rdap.n": -5, "rdap.ns": "b, a", "@x": "1", "ok": "True"}


def test_no_local_path_at_any_depth(case: Case, tmp_path: Path) -> None:
    mine = str(case.path)
    case.store.upsert_entity(Entity("file", "a.zip", attrs={
        "members": [{"path": "/home/me/a", "name": "x"}, {"deep": {"path": "/home/me/b"}}],
        "seen": {f"{mine}/files/a.zip": f"{mine}/x"}}))
    for fmt in ("csv", "geojson", "graphml", "stix"):
        out = case.export_data(fmt, tmp_path / fmt)
        data = out.read_bytes()
        if fmt == "csv":
            with zipfile.ZipFile(out) as z:
                data = z.read("entities.csv")
            assert b"[case]/files/a.zip" in data and b'""name"": ""x""' in data
        assert b"/home/me" not in data and mine.encode() not in data


def test_what_is_gone_and_the_changes(case: Case, tmp_path: Path) -> None:
    c = case.store
    dom, old = Entity("domain", "a.org", last_seen=5.0), Entity("domain", "ns1.old", last_seen=5.0)
    c.upsert_entity(dom)
    c.upsert_entity(old)
    c.upsert_relation(Relation(dom.id, old.id, "name_server", "infra.dns", {"role": "registrar"}, 5.0))
    with c.tx() as t:
        t.executemany("INSERT INTO changes(watch_id, entity_id, run_id, ts, module, kind, subject, attr, old_json,"
                      " new_json) VALUES (1,?,'r',86400,'infra.dns',?,?,?,?,?)", [
                          (dom.id, "removed", old.id, "", "null", "null"),
                          (dom.id, "changed", dom.id, "x", '"=1"', "[1]"),
                          (dom.id, "changed", dom.id, "path", '"/home/me"', "null"),
                          (dom.id, "changed", dom.id, "y", '{"path": "/home/me"}', json.dumps(f"{case.path}/f"))])
    with zipfile.ZipFile(case.export_data("csv", tmp_path)) as z:
        ents, rels, changes = (list(csv.DictReader(io.StringIO(z.read(n).decode("utf-8-sig"), newline="")))
                               for n in z.namelist())
    assert [(e["value"], e["gone_since"], e["gone_according_to"]) for e in ents] == [
        ("a.org", "", ""), ("ns1.old", "1970-01-02T00:00:00Z", "infra.dns")]
    assert rels[0]["gone_since"] == "1970-01-02T00:00:00Z" and rels[0]["role"] == "registrar"
    assert len(changes) == 3 and "/home/me" not in str(changes) and str(case.path) not in str(changes)
    gone = next(x for x in changes if x["kind"] == "removed")
    assert (gone["watched"], gone["item"], gone["relation"], gone["role"]) == (
        dom.id, old.id, "name_server", "registrar")
    assert next(x for x in changes if x["attribute"] == "x")["old"] == "'=1"
    root = ET.parse(case.export_data("graphml", tmp_path)).getroot()
    assert [d.text for d in root.iter(f"{NS}data") if d.get("key") in ("n_gone_since", "e_gone_since")] == [
        "1970-01-02T00:00:00Z"] * 2


def test_graphml(case: Case, tmp_path: Path) -> None:
    fill(case)
    root = ET.parse(case.export_data("graphml", tmp_path)).getroot()
    keys = {k.get("id"): k for k in root.findall(f"{NS}key")}
    nodes, edges = list(root.iter(f"{NS}node")), list(root.iter(f"{NS}edge"))
    ids = {n.get("id") for n in nodes}
    assert len(ids) == 25 and len(edges) == 2 and all(e.get(x) in ids for e in edges for x in ("source", "target"))
    assert all(d.get("key") in keys for n in (*nodes, *edges) for d in n)
    labels = {n.find(f"{NS}data[@key='n_label']").text for n in nodes}
    assert "ACME \ufffd\ud7ff & <b>'\"" in labels and "https://example.com/a?b=<c>&d" in labels


def test_stix(case: Case, tmp_path: Path) -> None:
    fill(case)
    bundle = json.loads(case.export_data("stix", tmp_path).read_text())
    assert bundle["type"] == "bundle" and UUID5.fullmatch(bundle["id"])
    objs = {o["id"]: o for o in bundle["objects"]}
    assert len(objs) == len(bundle["objects"]) == 25 + 2 + 1 and objs.pop(TLP["id"]) == TLP
    kinds: dict[str, list[dict]] = {}
    for o in objs.values():
        assert UUID5.fullmatch(o["id"]) and o["id"].startswith(o["type"] + "--") and o["spec_version"] == "2.1"
        assert o["object_marking_refs"] == [TLP["id"]]
        kinds.setdefault(o["type"], []).append(o)
        if o["type"] in ("identity", "location", "relationship", "x-osint-entity"):
            assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", o["created"])
            assert o["created"] <= o["modified"]
    assert {k: len(v) for k, v in kinds.items()} == {
        "domain-name": 1, "ipv4-addr": 2, "ipv6-addr": 1, "autonomous-system": 1, "url": 1, "email-addr": 1,
        "user-account": 1, "identity": 2, "x509-certificate": 1, "software": 1, "file": 2, "location": 2,
        "relationship": 2, "x-osint-entity": 9}
    # the id the standard prescribes: every tool gives this address the same one
    want = uuid.uuid5(uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7"), '{"value":"example.com"}')
    assert kinds["domain-name"][0]["id"] == f"domain-name--{want}"
    assert {(p["latitude"], p["longitude"]) for p in kinds["location"]} == {(37.5, 127.0), (-33.8, -151.2)}
    for r in kinds["relationship"]:
        assert r["source_ref"] in objs and r["target_ref"] in objs
    assert {r["relationship_type"] for r in kinds["relationship"]} == {"located-at", "resolves-to"}


def test_geojson_is_lon_lat(case: Case, tmp_path: Path) -> None:
    fill(case)
    data = json.loads(case.export_data("geojson", tmp_path).read_text())
    assert data["type"] == "FeatureCollection"
    points = {tuple(f["geometry"]["coordinates"]): f["properties"] for f in data["features"]}
    assert set(points) == {(127.0, 37.5), (-151.2, -33.8)}
    assert points[127.0, 37.5]["located_here"] == [{"type": "image", "value": "b.png"}]


def test_cli_format(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["case", "new", "demo"]) == 0
    out = tmp_path / "x.geojson"
    assert cli.main(["case", "export", "demo", "--format", "geojson", "-o", str(out)]) == 0 and out.is_file()
    assert cli.main(["case", "export", "demo", "--format", "geojson", "-o", str(out)]) == 1


@pytest.mark.parametrize("separator", [";", ",", "\t"])
def test_no_cell_begins_with_a_sign_whatever_the_separator(separator: str) -> None:
    import csv
    import io
    from itertools import product

    from osint_os.core.export_formats import _csv
    values = ["".join(x) + "=cmd|'/C calc'!A0" for n in range(4) for x in product("\n\r\t ;'\"a", repeat=n)]
    text = _csv(["v"], [[v] for v in values]).decode("utf-8-sig")
    for row in csv.reader(io.StringIO(text, newline=""), delimiter=separator):
        assert not [c for c in row if c.strip(" \t\r\n\"")[:1] == "="]
