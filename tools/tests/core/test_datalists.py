"""Local sanctions lists: download, parsers, search, CLI. Every name is invented."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import socket
import stat
import time
from pathlib import Path

import httpx
import pytest

import osint_os
from osint_os import cli
from osint_os.core import datalists as d
from osint_os.core.datalists import Entry
from osint_os.core.module import ModuleError

ETH = "0x" + "aB" * 20
XBT = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"
CUT = "DOB 01 Jan 1970; a.k.a. 'THE FERRYMAN'; Digital Currency Address - ETH 0xaBaB"
SDN = (
    f'101,"QUARLOV, Zdenko","individual","SDGT",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"{CUT}"\r\n'
    '102,"NORTHWIND FREIGHT, S.A.",-0- ,"CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,'
    '"Identification Number IMO 9074729."\r\n'
    '103,"GREY HERON","vessel","IRAN",-0- ,"X1","Tanker","99,144","1","Iran",-0- ,'
    '"Vessel Registration Identification IMO 9074729; MMSI 572469210."\r\n\x1a').encode()
ALT = b'101,1,"aka","KVARLOV, Zdenko",-0- \r\n101,2,"fka","KVARLOW, Z.",-0- \r\n\x1a'
COMMENTS = f'101,"{ETH[6:]}; alt. Digital Currency Address - XBT {XBT}."\r\n\x1a'.encode()
UN = """<?xml version="1.0" encoding="UTF-8"?>
<CONSOLIDATED_LIST dateGenerated="2026-12-20T00:00:00Z"><INDIVIDUALS><INDIVIDUAL>
<DATAID>1</DATAID><FIRST_NAME>ZDENKO</FIRST_NAME><SECOND_NAME>QUARLOV</SECOND_NAME>
<UN_LIST_TYPE>Test</UN_LIST_TYPE><REFERENCE_NUMBER>TEi.001</REFERENCE_NUMBER>
<NAME_ORIGINAL_SCRIPT>زدنكو كوارلوف</NAME_ORIGINAL_SCRIPT><NATIONALITY><VALUE>Ruritania</VALUE></NATIONALITY>
<INDIVIDUAL_ALIAS><QUALITY>Good</QUALITY><ALIAS_NAME>Z. Kvarlo; Denko Q</ALIAS_NAME></INDIVIDUAL_ALIAS>
<INDIVIDUAL_ALIAS><QUALITY>Low</QUALITY><ALIAS_NAME>Old Ferry</ALIAS_NAME></INDIVIDUAL_ALIAS>
<INDIVIDUAL_DATE_OF_BIRTH><TYPE_OF_DATE>EXACT</TYPE_OF_DATE><YEAR>1970</YEAR></INDIVIDUAL_DATE_OF_BIRTH>
</INDIVIDUAL></INDIVIDUALS><ENTITIES><ENTITY><FIRST_NAME>BLUE GULL</FIRST_NAME>
<REFERENCE_NUMBER>TEe.002</REFERENCE_NUMBER><COMMENTS1>Ship. IMO number: 9074729</COMMENTS1>
</ENTITY></ENTITIES></CONSOLIDATED_LIST>""".encode()
UK = """<?xml version="1.0"?><Designations><DateGenerated>23/12/2026</DateGenerated><Designation>
<UniqueID>TST0001</UniqueID><Names>
<Name><Name1>Z</Name1><Name6>KVARLO</Name6><NameType>Alias</NameType></Name>
<Name><Name1>Zdenko</Name1><Name2>Ivor</Name2>
<Name6>QUARLOV</Name6><NameType>Primary Name</NameType></Name></Names>
<NonLatinNames><NonLatinName><NameNonLatinScript>Зденко Кварлов</NameNonLatinScript></NonLatinName>
</NonLatinNames>
<RegimeName>Test Regulations</RegimeName><IndividualEntityShip>Individual</IndividualEntityShip>
<IndividualDetails><Individual><DOBs><DOB>dd/mm/1970</DOB></DOBs></Individual></IndividualDetails>
</Designation><Designation><UniqueID>TST0002</UniqueID>
<Names><Name><Name6>GREY HERON</Name6><NameType>Primary Name</NameType></Name></Names>
<IndividualEntityShip>Ship</IndividualEntityShip>
<ShipDetails><Ship><IMONumbers><IMONumber>IMO9074729</IMONumber></IMONumbers></Ship></ShipDetails>
</Designation></Designations>""".encode()
FILES = {"SDN.CSV": SDN, "ALT.CSV": ALT, "SDN_COMMENTS.CSV": COMMENTS, "consolidated.xml": UN,
         "UK-Sanctions-List.xml": UK}


class Peer:
    def get_extra_info(self, name):
        return ("93.184.215.14", 443)


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))

    async def gai(self, host, port, *a, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", port))]
    monkeypatch.setattr("asyncio.BaseEventLoop.getaddrinfo", gai)


def server(**change):
    """Transport that serves FILES; a value may also be (status, headers)."""
    files, asked = {**FILES, **change}, []

    def handler(req: httpx.Request) -> httpx.Response:
        asked.append(str(req.url))
        got = files[req.url.path.rpartition("/")[2]]
        status, headers, body = (200, {}, got) if isinstance(got, bytes) else (*got, b"")
        return httpx.Response(status, headers=headers, stream=httpx.ByteStream(body),
                              extensions={"network_stream": Peer()})
    t = httpx.MockTransport(handler)
    t.asked = asked
    return t


async def test_download_records_and_finds(cfg) -> None:
    assert [r["state"] for r in d.status()] == ["missing"] * 3
    web = server()
    rows = await d.update_sanctions(cfg, transport=web)
    assert [(r["id"], r["state"], r["updated"], r["entries"]) for r in rows] == [
        ("ofac", "ok", True, 3), ("un", "ok", True, 2), ("uk", "ok", True, 2)]
    assert len(web.asked) == 5 and all(u.startswith("https://") for u in web.asked)
    assert rows[0]["files"][0] == {"url": web.asked[0], "sha256": hashlib.sha256(SDN).hexdigest(),
                                   "size": len(SDN)}
    assert rows[1]["published"] == "2026-12-20" and rows[2]["published"] == "2026-12-23"
    for f in d.lists_dir().iterdir():
        assert stat.S_IMODE(f.stat().st_mode) == 0o600
    assert len(list(d.lists_dir().iterdir())) == 3          # no temporary files

    got = d.search("person", "zdenko  Quarlov")
    assert [(h.list_id, h.score, h.ref) for h in got["hits"]] == [
        ("ofac", 100, "101"), ("un", 100, "TEi.001"), ("uk", 90, "TST0001")]
    assert "1970" in got["hits"][1].details and "Ruritania" in got["hits"][1].details
    assert got["hits"][2].name == "Zdenko Ivor QUARLOV"     # the primary name, not the alias before it


async def test_exact_identifiers(cfg) -> None:
    await d.update_sanctions(cfg, transport=server())
    ships = d.search("vessel", "imo:9074729")["hits"]       # not the company with the same number
    assert {(h.list_id, h.ref, h.by, h.score) for h in ships} == {
        ("ofac", "103", "id", 100), ("un", "TEe.002", "id", 100), ("uk", "TST0002", "id", 100)}
    assert [h.ref for h in d.search("vessel", "572469210")["hits"]] == ["103"]
    # the first address is cut in two between SDN.CSV and SDN_COMMENTS.CSV
    for address in (ETH, ETH.lower(), XBT):
        assert [h.ref for h in d.search("crypto_address", address)["hits"]] == ["101"], address
    assert d.search("crypto_address", XBT.swapcase())["hits"] == []
    assert d.search("vessel", "imo:9187629")["hits"] == []


async def test_scripts_and_weak_aliases(cfg) -> None:
    await d.update_sanctions(cfg, transport=server())
    assert [h.list_id for h in d.search("person", "КВАРЛОВ Зденко")["hits"]] == ["uk"]
    assert [h.list_id for h in d.search("person", "زدنکو کوارلوف")["hits"]] == ["un"]     # Persian kaf
    weak, = d.search("person", "Old Ferry")["hits"]
    assert weak.score == 70 and weak.list_id == "un"
    assert d.search("person", "Old Ferry Smith")["hits"] == []
    assert [h.score for h in d.search("keyword", "the ferryman")["hits"]] == [70]


async def test_one_list_down_keeps_the_older_copy(cfg) -> None:
    await d.update_sanctions(cfg, transport=server())
    before = d._path(d.SOURCES[1]).read_bytes()
    for bad, why in (((503, {"retry-after": "999"}), "503"), (b"<html></html>", "expected document"),
                     (UN[:-40], "XML"),
                     (b"<CONSOLIDATED_LIST/>", "no entries"), ((302, {"location": "https://evil.example/x"}),
                      "not declared"),
                     ((302, {"location": "http://scsanctions.un.org/x"}), "redirect")):
        rows = await d.update_sanctions(cfg, transport=server(**{"consolidated.xml": bad}))
        assert [r["updated"] for r in rows] == [True, False, True] and why in rows[1]["error"], rows[1]
        assert rows[1]["state"] == "ok" and d._path(d.SOURCES[1]).read_bytes() == before


async def test_tor_mode_goes_to_the_proxy_only(cfg, monkeypatch) -> None:
    async def leak(self, host, port, *a, **kw):
        raise AssertionError(f"local lookup of {host}")
    monkeypatch.setattr("asyncio.BaseEventLoop.getaddrinfo", leak)
    tor = dataclasses.replace(cfg, net_mode="tor", proxy="socks5h://127.0.0.1:1", proxy_kind="tor")
    rows = await d.update_sanctions(tor)
    assert [r["state"] for r in rows] == ["missing"] * 3
    assert all("cannot reach" in r["error"] for r in rows)


async def test_size_cap_and_shrunken_list(cfg, monkeypatch) -> None:
    small = tuple(dataclasses.replace(s, urls=tuple((u, 100) for u, _ in s.urls)) for s in d.SOURCES)
    with monkeypatch.context() as m:
        m.setattr(d, "SOURCES", small)
        rows = await d.update_sanctions(cfg, transport=server())
        assert all(not r["updated"] and "limit" in r["error"] and r["state"] == "missing" for r in rows)
    await d.update_sanctions(cfg, transport=server())
    rows = await d.update_sanctions(cfg, transport=server(**{"SDN.CSV": SDN[:SDN.index(b"\r\n") + 2]}))
    assert not rows[0]["updated"] and "incomplete" in rows[0]["error"] and rows[0]["entries"] == 3


@pytest.mark.parametrize("xml", [
    b'<!DOCTYPE CONSOLIDATED_LIST><CONSOLIDATED_LIST/>',
    b'<!DOCTYPE r [<!ENTITY a "b"><!ENTITY c "&a;&a;">]><CONSOLIDATED_LIST>&c;</CONSOLIDATED_LIST>',
    b'<!DOCTYPE r SYSTEM "file:///etc/passwd"><CONSOLIDATED_LIST/>',
    b"<CONSOLIDATED_LIST>" + b"<a>" * 50 + b"</a>" * 50 + b"</CONSOLIDATED_LIST>",
    b"<CONSOLIDATED_LIST><INDIVIDUAL><FIRST_NAME>" + b"x" * 300_000
    + b"</FIRST_NAME></INDIVIDUAL></CONSOLIDATED_LIST>",
    b"<CONSOLIDATED_LIST>&nope;</CONSOLIDATED_LIST>", b"", b"\x00\xff"])
def test_hostile_xml_is_refused(xml) -> None:
    with pytest.raises(ValueError):
        d.parse_un([xml])


def test_a_web_page_is_no_table() -> None:
    with pytest.raises(ValueError, match="table"):
        d.parse_ofac([b"<html>\n<body>maintenance, sorry</body>", ALT, COMMENTS])


# ------------------------------------------------------------------ names
def put(*names: str | list[str], kind: str = "person", n: int = 0) -> None:
    d.ensure_private_dir(d.lists_dir())
    entries = [Entry(str(i), kind, [(x, False) for x in ([e] if isinstance(e, str) else e)])
               for i, e in enumerate(names, 1)]
    entries += [Entry(f"f{i}", kind, [(f"filler{i} other{i}", False)]) for i in range(n)]
    s = d.SOURCES[0]
    d.write_private(d._path(s), d._build({"format": d.FORMAT, "list": s.label, "list_date": "2026-12-24",
                                          "published": "", "retrieved_at": time.time()}, entries))


def refs(text: str, type_: str = "person") -> list[str]:
    return [h.ref for h in d.search(type_, text)["hits"]]


def test_words() -> None:
    assert d.words("AL-QUÄRLØV, Żdenko") == d.words("zdenko quarlov")
    assert d.words("Acme Trading, S.A. de C.V.") == ("acme", "trading")
    assert d.words("김 정은") == d.words("김정은") == ("김정은",)
    assert d.words("Mohamed") == d.words("MUHAMMAD") and d.words("The Co") == ("co", "the")
    assert d.words("...") == ()


def test_close_spellings_and_extra_names() -> None:
    put("QUARLOV, Zdenko Anatolijevitch", "MARIO, Teskovar", n=500)
    assert refs("Zdenko Quarlov") == refs("Zdenko Quarlow") == ["1"]
    assert refs("Zdenko Anatolyevich Quarlov") == ["1"]
    assert refs("Maria Teskovar") == [] and refs("Mario Teskovar") == ["2"]
    assert refs("Zdenko Smith") == [] and refs("Peter Quarlov") == []


def test_common_names_do_not_flood() -> None:
    put(*[f"HASSAN, Omar {w}lomat{w}" for w in "bcdfghjklm"], "HASSAN", "OMAR, Hassan", n=300)
    one = d.search("person", "Hassan")                           # the whole name first, then a few weak ones
    assert [h.ref for h in one["hits"]][0] == "11" and [h.score for h in one["hits"]][0] == 70
    assert len(one["hits"]) == d.MAX_PER_LIST and one["left_out"] == 7
    assert all(h.score < 60 for h in one["hits"][1:])
    two = d.search("person", "Omar Hassan")
    assert [h.ref for h in two["hits"]] == ["12"] and two["left_out"] == 10     # said, not dropped
    put(*["HASSAN, Omar"] * 9, n=300)
    got = d.search("person", "Omar Hassan")
    assert len(got["hits"]) == d.MAX_PER_LIST and got["left_out"] == 4


def test_kinds_and_odd_input() -> None:
    put("NORTHWIND FREIGHT, S.A.", kind="entity", n=50)
    assert refs("Northwind Freight Ltd", "organization") == refs("northwind freight", "keyword") == ["1"]
    assert refs("Northwind Freight", "person") == []
    for bad in ("!!!", " ".join(f"w{i}" for i in range(13))):
        with pytest.raises(ModuleError) as e:
            d.search("keyword", bad)
        assert e.value.code == "bad_input"
    for odd in ("' OR 1=1 --", "a\0b", "%", "x" * 4000):
        try:
            assert refs(odd, "keyword") == []
        except ModuleError as e:
            assert e.code == "bad_input"


def test_damaged_file() -> None:
    put("QUARLOV, Zdenko")
    for junk in (b"not a database", b"", d._path(d.SOURCES[0]).read_bytes()[:5000]):
        d._path(d.SOURCES[0]).write_bytes(junk)
        assert d.status()[0]["state"] == "damaged"
        got = d.search("person", "Zdenko Quarlov")
        assert got["not_checked"][0] == {"list": "OFAC SDN", "reason": "damaged"}
        assert {x["reason"] for x in got["not_checked"][1:]} == {"missing"} and got["lists"] == []


def test_one_word_and_long_names_are_never_dropped_silently() -> None:
    put("QUARLOV, Zdenko Ivorovich", n=300)
    hit, = d.search("person", "Quarlov")["hits"]
    assert hit.ref == "1" and hit.score < 60
    assert refs("Quarlow") == []                    # one word: no close spellings
    # both words are there, but five rarer ones as well
    put("QUARLOV BRESK TAMMER OLDIN FESK, Zdenko Marwen Ulf", n=300)
    got = d.search("person", "Zdenko Quarlov")
    assert len(got["hits"]) + got["left_out"] == 1


def test_a_list_that_cannot_answer_says_so() -> None:
    d.ensure_private_dir(d.lists_dir())
    s = d.SOURCES[0]
    d.write_private(d._path(s), d._build(
        {"format": d.FORMAT, "list": s.label, "list_date": "x", "published": "", "retrieved_at": time.time()},
        [Entry("1", "vessel", [("GREY HERON", False)], ids={"imo:9074729"})]))
    for type_, value in (("vessel", "572469210"), ("person", "Виктор Кварлов"), ("person", "김정은"),
                         ("crypto_address", XBT)):
        got = d.search(type_, value)
        assert got["not_checked"][0] == {"list": "OFAC SDN", "reason": "unsupported"}, value
        assert got["lists"] == []
    for type_, value in (("vessel", "imo:9187629"), ("person", "Zdenko Quarlov"),
                         ("keyword", "Кварлов Bout")):
        assert [m["list"] for m in d.search(type_, value)["lists"]] == ["OFAC SDN"], value


async def test_an_empty_or_cut_file_never_replaces_a_good_copy(cfg) -> None:
    many = b"".join(b'101,%d,"aka","KVARLOV%d, Zdenko",-0- \r\n' % (i, i) for i in range(40))
    notes = b"".join(b'%d,"text"\r\n' % i for i in range(1000, 1040))
    await d.update_sanctions(cfg, transport=server(**{"ALT.CSV": many, "SDN_COMMENTS.CSV": notes}))
    before = d._path(d.SOURCES[0]).read_bytes()
    for change in ({"ALT.CSV": b""}, {"SDN_COMMENTS.CSV": b""}, {"ALT.CSV": many[:700]},
                   {"SDN_COMMENTS.CSV": notes[:200]}):
        rows = await d.update_sanctions(cfg, transport=server(**{
            "ALT.CSV": many, "SDN_COMMENTS.CSV": notes, **change}))
        assert not rows[0]["updated"] and rows[0]["state"] == "ok", change
        assert d._path(d.SOURCES[0]).read_bytes() == before
    rows = await d.update_sanctions(cfg, transport=server(**{"ALT.CSV": many, "SDN_COMMENTS.CSV": notes}))
    assert rows[0]["updated"]


async def test_an_empty_file_is_refused_on_the_first_download_too(cfg) -> None:
    for name in ("ALT.CSV", "SDN_COMMENTS.CSV"):
        rows = await d.update_sanctions(cfg, transport=server(**{name: b""}))
        assert rows[0]["state"] == "missing" and "no rows" in rows[0]["error"]


def test_fewer_names_with_the_same_entries_is_refused() -> None:
    def un(aliases: int) -> bytes:
        return (b"<CONSOLIDATED_LIST><INDIVIDUAL><DATAID>1</DATAID><FIRST_NAME>Zdenko</FIRST_NAME>"
                + b"".join(b"<INDIVIDUAL_ALIAS><ALIAS_NAME>Alias%d</ALIAS_NAME></INDIVIDUAL_ALIAS>" % i
                           for i in range(aliases)) + b"</INDIVIDUAL></CONSOLIDATED_LIST>")
    d.ensure_private_dir(d.lists_dir())
    d._store(d.SOURCES[1], [un(20)], [])
    with pytest.raises(ValueError, match="names"):
        d._store(d.SOURCES[1], [un(3)], [])
    d._store(d.SOURCES[1], [un(19)], [])


def test_one_record_cannot_exhaust_the_parser() -> None:
    row = b'1,"A","","","","","","","","","",""\n'
    one = b"<Designations><Designation>%s</Designation></Designations>"
    start = time.monotonic()
    for parse, files in (
        (d.parse_ofac, [row, ALT, b'1,"aaaaaaaaaaaa"\n' * 100_000]),
        (d.parse_uk, [one % (b"aaaaaaa<b/>" * 100_000)]),                    # text between children
        (d.parse_uk, [one % (b"<b/>" * 1_000_000)]),
        (d.parse_uk, [one % b"".join(b"<b%d/>" % i for i in range(100_000))]),
        (d.parse_uk, [b"<Designations>" + b"".join(b"<b%d/>" % i for i in range(100_000))
                      + b"</Designations>"])):
        with pytest.raises(ValueError):
            parse(files)
    # the same number twice: the remarks belong to one of them only
    _, twice = d.parse_ofac([row * 3, ALT, b'1,"' + b"a" * 1000 + b'"\n'])
    assert [len(e.details) for e in twice] == [1000, 0, 0]
    assert time.monotonic() - start < 5


def test_a_download_date_in_the_future_is_outdated() -> None:
    put("QUARLOV, Zdenko")
    now = time.time()
    with pytest.MonkeyPatch.context() as m:
        m.setattr(time, "time", lambda: now - 40 * 86400)
        row = d.status()[0]
    assert row["state"] == "outdated" and row["age_days"] < 0


# ------------------------------------------------------------------ CLI and gateway
def run(capsys, *argv: str) -> tuple[int, str, str]:
    rc = cli.main(list(argv))
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


def test_cli(capsys, monkeypatch, cfg) -> None:
    real, web = d.update_sanctions, server(**{"consolidated.xml": b"<html/>"})
    monkeypatch.setattr(d, "update_sanctions", lambda c, **kw: real(cfg, transport=web, **kw))
    rc, out, err = run(capsys, "data", "status")
    assert rc == 0 and out.count("not on this computer") == 3 and "osint data update sanctions" in err
    assert web.asked == []
    rc, out, err = run(capsys, "data", "update", "sanctions")
    assert rc == 4 and "3 entries" in out and "UN: not updated" in err and "older copy" not in err
    web = server()
    assert run(capsys, "data", "update", "sanctions")[0] == 0
    web = server(**{"consolidated.xml": b"<html/>"})
    assert "older copy is kept" in run(capsys, "data", "update", "sanctions")[2]
    rc, out, _ = run(capsys, "data", "status", "--json")
    assert rc == 0 and [json.loads(x)["state"] for x in out.splitlines()] == ["ok"] * 3
    assert run(capsys, "data", "update")[0] == 1 and run(capsys, "data", "status", "sanctions")[0] == 1


def test_only_the_command_downloads() -> None:
    """D3: no other code of the engine, Studio or the AI gateway names the download."""
    root = Path(osint_os.__file__).parent
    users = {p.relative_to(root).as_posix() for p in root.rglob("*.py")
             if "update_sanctions" in p.read_text(encoding="utf-8")}
    assert users == {"cli.py", "core/datalists.py"}
