"""person.sanctions through a whole run; invented names only."""

from __future__ import annotations

import json
import time

import pytest

from osint_os.core import datalists as d
from osint_os.core.case import Case
from osint_os.core.datalists import Entry
from osint_os.core.entities import Entity, Evidence, LogEvent, Relation
from osint_os.core.findings import describe
from osint_os.core.testing import FakeContext, collect
from osint_os.modules.person.sanctions import Sanctions


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))


def put(source: int, *entries: Entry, days: int = 0) -> None:
    s = d.SOURCES[source]
    d.ensure_private_dir(d.lists_dir())
    d.write_private(d._path(s), d._build({"format": d.FORMAT, "list": s.label, "list_date": "2026-12-24",
                                          "published": "", "files": [],
                                          "retrieved_at": time.time() - days * 86400},
                                         entries))


QUARLOV = Entry("101", "person", [("QUARLOV, Zdenko", False)], program="SDGT", details="DOB 1970")
HERON = Entry("103", "vessel", [("GREY HERON", False)], ids={"imo:9074729"})


async def go(type_: str, value: str):
    ent = Entity(type_, value)
    ctx = FakeContext(Sanctions, entity=ent)
    out = await collect(Sanctions(), ctx, ent)
    assert ctx.http.calls == [] and ctx.dns.calls == []     # nothing leaves the computer
    return ctx, out


async def test_no_list_names_the_command_and_is_no_all_clear() -> None:
    _, out = await go("person", "Zdenko Quarlov")
    text = " ".join(x.message for x in out if hasattr(x, "message"))
    assert "osint data update sanctions" in text and "no candidate" not in text
    me = next(x for x in out if getattr(x, "type", "") == "person")
    assert len(me.attrs["sanctions_check"]["not_checked"]) == 3 and not me.attrs["sanctions_check"]["lists"]


async def test_long_text_is_not_an_error() -> None:
    _, out = await go("keyword", " ".join(f"w{i}" for i in range(20)))
    assert [x.level for x in out] == ["info"]


async def test_candidate_never_merges_with_the_input() -> None:
    for i in range(3):
        put(i, QUARLOV, HERON)
    ctx, out = await go("person", "QUARLOV, Zdenko")
    me, *cands = [f for f in out if isinstance(f, Entity)]
    assert me.attrs["sanctions_check"]["candidates"] == 3 and "match" not in me.attrs
    assert [c.value for c in cands] == [f"QUARLOV, Zdenko [{x} 101]" for x in ("OFAC SDN", "UN", "UK")]
    assert cands[0].attrs["match"] == {"score": 100, "matched_name": "QUARLOV, Zdenko", "list": "OFAC SDN",
                                       "list_date": "2026-12-24", "ref": "101", "by": "name"}
    assert "check it" in cands[0].attrs["note"]
    rels = [f for f in out if isinstance(f, Relation)]
    assert {r.kind for r in rels} == {"mentions"} and {r.src for r in rels} == {me.id}
    ev, = [f for f in out if isinstance(f, Evidence)]
    assert len(json.loads(ctx.evidence[ev.sha256])["candidates"]) == 3


async def test_nothing_found_old_and_missing_lists_are_said() -> None:
    put(0, QUARLOV, days=45)
    _, out = await go("person", "Anna Example")
    logs = [f.message for f in out if isinstance(f, LogEvent)]
    assert "45 days old" in logs[0] and "not checked" in logs[1] and "UN, UK" in logs[1]
    assert "no candidate in OFAC SDN (2026-12-24)" in logs[2]
    assert not [f for f in out if isinstance(f, Relation)]


async def test_findings_and_report(tmp_path, cfg) -> None:
    put(0, QUARLOV, HERON, days=45)
    put(1, QUARLOV)
    with Case.create(tmp_path / "cases", "s", config=cfg, registry={Sanctions.name: Sanctions}) as c:
        for text, type_ in (("Zdenko Quarlov", "person"), ("imo:9074729", "vessel")):
            events = [e async for e in c.run(text, type=type_, actor="cli")]
            assert events[-1].data["status"] == "ok", events
        rows = c.findings()
        assert "contacts" not in {f["kind"] for f in rows}      # a candidate is not a contact that was found
        hits = [f for f in rows if f["kind"] == "sanctions_candidate"]
        assert len(hits) == 3 and all(f["severity"] == "check" and f["evidence"] for f in hits)
        ship, = [f for f in hits if f["entity_id"] == "vessel:imo:9074729"]
        assert ship["params"] == {
            "input": "imo:9074729", "score": 100, "matched_name": "GREY HERON", "list": "OFAC SDN",
            "list_date": "2026-12-24", "ref": "103", "by": "id",
            "candidate_id": "keyword:GREY HERON [OFAC SDN 103]"}
        old = [f for f in rows if f["kind"] == "list_outdated"]
        assert {f["severity"] for f in old} == {"info"} and len(old) == 2
        assert {"input": "Zdenko Quarlov", "list": "OFAC SDN", "list_date": "2026-12-24", "days": 45} in [
            f["params"] for f in old]
        assert "possible match" in describe(ship) and "확인 필요" in describe(ship, "ko")
        c.set_finding_status(ship["id"], "rejected", "gui")
        # updated lists: the note goes, the verdict stays
        put(0, QUARLOV, HERON)
        [e async for e in c.run("imo:9074729", type="vessel", actor="cli")]
        now = {f["id"]: f for f in c.findings()}
        assert now[ship["id"]]["status"] == "rejected"
        left = [f["entity_id"] for f in now.values() if f["kind"] == "list_outdated"]
        assert left == ["person:Zdenko Quarlov"]
        assert "possible match on the" in c.report("md").read_text()


async def test_large_list_stays_fast() -> None:
    put(0, QUARLOV, *(Entry(f"f{i}", "person", [(f"name{i % 997} family{i}", False),
                                                (f"alias{i % 499} family{i} third{i % 7}", False)])
                      for i in range(20_000)))
    start = time.monotonic()
    _, out = await go("person", "Zdenko Quarlov")
    assert time.monotonic() - start < 2 and any(isinstance(f, Relation) for f in out)
