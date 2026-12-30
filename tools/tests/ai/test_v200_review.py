"""2.0.0: the findings of the last security review."""
from __future__ import annotations

import json
import multiprocessing
import time

import pytest

from osint_os import api
from osint_os.ai import files as F
from osint_os.ai import pages as P
from osint_os.ai.policy import GatewayLog
from osint_os.core import webpage, webrender
from osint_os.core.backlinks import key, same_address
from osint_os.core.case import Case
from osint_os.core.entities import Entity, Evidence
from osint_os.core.export import export_case
from osint_os.core.importer import import_case
from osint_os.core.report import render
from osint_os.modules.person._profiles import on_platform, profile_of

from .conftest import unwrap
from .test_page_files import A, B, _file, _html, _open, site  # noqa: F401 - a fixture
from .test_pictures import RED, png
from .test_v170_review import _fact, _record, known  # noqa: F401 - a fixture

AI = "mcp:claude"
SAID = "The owner is Kim SECRETWORD"


# -------------------------------------------------------------------------- F1: who wrote the description
async def test_a_description_by_an_ai_is_marked_everywhere(make_gw, root, cfg, tmp_path) -> None:
    gw = make_gw()
    assert (await gw.call(AI, "case_create", {"name": "made", "description": SAID}))["ok"]
    [row] = unwrap((await gw.call(AI, "case_list", {}))["data"])
    assert row["description_by"] == AI and "not checked" in row["description_note"]
    assert SAID not in gw.log.path.read_text()
    with api.open_case("made") as c:
        first = c.audit()[0]
        assert (first["action"], first["actor"]) == ("case.create", AI)
        for lang, mark in (("en", "written by an AI, not checked by a person"),
                           ("ko", "AI가 적음, 사람이 확인하지 않음")):
            for fmt in ("md", "html"):
                text = render(c, fmt, lang).decode()
                assert "SECRETWORD" in text and mark in text
                without = render(c, fmt, lang, {"sections": ["summary", "findings"]})
                assert b"SECRETWORD" not in without
        said = json.loads(render(c, "json"))["case"]
        assert said["description_by"] == AI and said["description_by_ai"] is True
        archive = export_case(c, tmp_path / "x.tar.zst")
    with Case.open(root, import_case(root, archive, name="theirs", actor="gui"), config=cfg) as c:
        assert c.settings["description_by"] == f"imported:{AI}"
        assert "written by an AI" in render(c, "md").decode()
    with api.open_case("made") as c:
        c.update_settings(actor="gui", title="other", description=SAID)     # saved again, not rewritten
        assert c.settings["description_by"] == AI
        c.update_settings(actor="gui", description="My own words")
        assert c.settings["description_by"] == ""
        assert "written by an AI" not in render(c, "md", options={"sections": ["summary"]}).decode()
        assert "My own words" in render(c, "md", options={"sections": ["summary"]}).decode()
    with api.create_case("mine", description="by me") as c:
        assert c.settings["description_by"] == "" and c.audit()[0]["actor"] == "system"


# ---------------------------------------------------------------------------- F2: what stays in the logs
async def test_what_an_ai_wrote_goes_with_the_item(known) -> None:  # noqa: F811
    gw, opener, _ = known
    source = "https://secretword.example/x"
    d = await _record(gw, facts=[_fact(SAID, sources=[source])])
    note, eid = d["facts"][0]["note"], d["facts"][0]["entity_id"]
    await _record(gw, facts=[_fact("another text", replaces=note)])
    await _record(gw, withdraw=[note])
    with opener() as c:
        rows = {r["action"]: r["params"] for r in c.audit()}
        assert rows["note.replace"]["was"].startswith(f"[sure] {SAID}")
        assert rows["note.replace"]["was_sources"]
        assert rows["note.withdraw"]["was"].endswith("another text")
        raw = "".join(r[0] for r in c.store._q("SELECT params_json FROM audit"))
        assert "SECRETWORD" not in raw and "secretword" not in raw and "another text" not in raw
        [fact] = next(r["params"]["args"]["facts"] for r in c.audit() if r["action"] == "ai.tool" and
                      r["params"]["tool"] == "record" and "facts" in r["params"]["args"])
        assert fact["chars"] == len(SAID) and fact["sources"] == 1
        c.remove_entity(eid, actor="gui")
        assert not [r for r in c.audit() if "was" in r["params"]] and c.verify_audit()[0]
    for p in opener().path.glob("case.db*"):
        assert b"SECRETWORD" not in p.read_bytes()
    assert "secretword" not in gw.log.path.read_text().lower()


def _writer(path, n: int) -> None:
    log = GatewayLog(path)
    for i in range(n):
        log.write(actor=AI, tool="leads", case="stays", args={"case": "stays", "limit": i}, result="ok")


def test_a_deleted_case_leaves_the_log_of_the_gateway(make_case) -> None:
    for name in ("gone", "stays"):
        make_case(name)
    log = GatewayLog()
    log.write(actor=AI, tool="case_create", args={"name": "gone"}, result="ok")
    log.write(actor=AI, tool="record", case="gone", args={"case": "gone"}, result="ok")
    log.write(actor=AI, tool="record", case="gone", args={"case": "gone", "x": ["y" * 290] * 99},
              result="ok")
    log.write(actor=AI, tool="detect", args={"text": "gone"}, result="ok")
    log.path.replace(log._older)
    log.write(actor=AI, tool="leads", case="gone", args={"case": "gone"}, result="ok")
    log.write(actor=AI, tool="leads", case="gone-2", args={"case": "gone-2"}, result="ok")
    # the gateway writes at the same time, and no line of another case is lost
    other = multiprocessing.get_context("fork").Process(target=_writer, args=(log.path, 300))
    other.start()
    api.delete_case("gone", actor="gui")
    for _ in range(20):
        assert log.forget("nobody")
    other.join()
    now, old = (p.read_text().splitlines() for p in (log.path, log._older))
    assert [json.loads(x)["tool"] for x in old] == ["detect"]
    cases = [json.loads(x)["case"] for x in now]
    assert cases.count("stays") == 300 and "gone-2" in cases and "gone" not in cases
    assert log.path.stat().st_mode & 0o777 == 0o600


# ------------------------------------------------------------------------- F3: a session for one case only
async def test_a_bound_session_gets_no_other_case(make_gw, make_case) -> None:
    for name in ("a", "b"):
        make_case(name)
    gw = make_gw()
    for tool, args in (("graph_query", {"case": "b"}), ("graph_query", {"case": "none"}),
                       ("record", {"case": "b", "withdraw": [1]}), ("case_create", {"name": "c"})):
        res = await gw.call(AI, tool, args, only_case="a")
        assert not res["ok"] and "opened for the case 'a'" in res["error"]
    assert (await gw.call(AI, "graph_query", {"case": "a"}, only_case="a"))["ok"]
    assert (await gw.call(AI, "detect", {"text": "kim"}, only_case="a"))["ok"]
    rows = unwrap((await gw.call(AI, "case_list", {}, only_case="a"))["data"])
    assert [x["name"] for x in rows] == ["a"]
    every, bound = ({x["name"] for x in gw.tool_schemas(k)} for k in ("", "a"))
    assert every - bound == {"case_create"}
    with api.open_case("b") as c:                       # nothing is written into the case that was refused
        assert [r["action"] for r in c.audit()] == ["case.create"]
    assert (await gw.call(AI, "graph_query", {"case": "b"}))["ok"]          # without a case as before
    assert len(unwrap((await gw.call(AI, "case_list", {}))["data"])) == 2


# ---------------------------------------------------------------------------- F4: what pages write to disk
async def test_pages_and_their_pictures_have_one_limit(site, monkeypatch) -> None:  # noqa: F811
    gw, opener, pages, _ = site
    shot = png([RED * 1280] * 900, 1280)

    async def rendered(config, url, policy, look):
        look.png = shot
        return webpage.HttpResponse(200, url, {"content-type": "text/html"}, b"<p>drawn " + b"w " * 900)
    monkeypatch.setattr(webrender, "unavailable", lambda _c: "")
    monkeypatch.setattr(webrender, "render", rendered)
    pages[f"{A}/one"], pages[f"{A}/two"] = _html("<p>1" + "x" * 3000), _html("<p>2" + "y" * 3000)
    monkeypatch.setattr(F, "MAX_CASE", 4000)
    assert (await _open(gw, f"{A}/one"))["ok"]
    res = await _open(gw, f"{A}/two")
    assert not res["ok"] and "is the most" in res["error"] and "pages, pictures, files" in res["error"]
    assert (await _open(gw, f"{A}/one"))["ok"]                      # the same bytes need no more room
    res = await _open(gw, f"{B}/drawn", render=True)
    assert not res["ok"] and "is the most" in res["error"]
    monkeypatch.setattr(F, "MAX_CASE", 3004 + 1809 + 50)       # the page fits, its picture does not
    d = (await _open(gw, f"{B}/drawn", picture=True))["data"]
    assert "is the most" in d["picture_note"] and "picture" not in d
    with opener() as c:
        assert sum(e["size"] for e in c.evidence()) == sum(
            p.stat().st_size for p in (c.path / "evidence").rglob("*") if p.is_file()) < F.MAX_CASE


async def test_of_a_file_that_is_too_large_only_the_beginning_is_kept(site, monkeypatch) -> None:  # noqa: F811
    gw, opener, pages, _ = site
    monkeypatch.setattr(webpage, "MAX_FILE", 40_000)
    monkeypatch.setattr(webpage, "MAX_CUT", 9000)
    pages[f"{A}/big.pdf"] = _file(b"%PDF-1.4\n" + b"x" * 90_000, "application/pdf")
    pages[f"{A}/big.bin"] = _file(b"\0\1\2" + b"x" * 90_000, "application/octet-stream")
    d = (await _open(gw, f"{A}/big.pdf"))["data"]
    assert "more than 40000 bytes" in d["note"]
    assert (await _open(gw, f"{A}/big.bin"))["ok"]
    with opener() as c:
        kept = {e["url"]: e for e in c.evidence()}
        assert kept[f"{A}/big.pdf"]["size"] == kept[f"{A}/big.bin"]["size"] == 9000
        assert "only the first 9000 bytes" in kept[f"{A}/big.pdf"]["note"]


# --------------------------------------------------------------------------------- F6: what is no address
async def test_an_account_that_is_no_address(site) -> None:  # noqa: F811
    gw, opener, _, _ = site
    bad = "https://[x.example/a"
    assert key(bad) == bad and not on_platform(bad) and profile_of(bad) is None
    with opener() as c:
        c.store.upsert_entity(Entity("account", bad, sources=["person.maigret"]))
        c.store.upsert_entity(Entity("account", bad + "/2", sources=["ai"]))
        assert same_address(c.store, [f"account:{bad}"]) == {}
    for tool, args in (("leads", {}), ("graph_query", {}), ("entity_get", {"entity_id": f"account:{bad}"}),
                       ("open_page", {"url": f"{A}/"}), ("pivot_passive", {"entity_id": f"account:{bad}/2"})):
        res = await gw.call(AI, tool, {"case": "c1", **args})
        assert res["ok"] or tool == "pivot_passive" and "Invalid IPv6" not in res["error"], (tool, res)


# -------------------------------------------------------------------------- F7: short addresses in an hour
async def test_only_so_many_short_addresses_in_an_hour(site, monkeypatch) -> None:  # noqa: F811
    gw, opener, pages, _ = site
    monkeypatch.setattr(P, "MAX_SHORT", 3)
    now = [time.time()]
    gw.clock = lambda: now[0]
    pages[f"{A}/"] = _html("".join(f"<a href=/l{i}>l{i}</a>" for i in range(9)))
    pages |= {f"{A}/l{i}": _html("<p>x") for i in range(9)}
    assert (await _open(gw, f"{A}/"))["ok"]                                         # 1
    for i in range(9):                                                              # links of a page
        assert (await _open(gw, f"{A}/l{i}"))["ok"]
    for _ in range(3):
        await _open(gw, f"{B}/")                                                    # 2, however often
    await gw.call(AI, "run_passive", {"case": "c1", "input": "secret.example.com", "type": "domain",
                                      "modules": ["infra.dns"]})                    # 3: a name goes out, too
    res = await _open(gw, f"{B}/another")
    assert not res["ok"] and "limit" in res["error"] and "suggest" in res["error"] \
        and "investigator" in res["error"]
    res = await gw.call(AI, "run_passive", {"case": "c1", "input": "more.example.com", "type": "domain",
                                            "modules": ["infra.dns"]})
    assert not res["ok"] and "limit" in res["error"]
    with opener() as c:                                 # what the investigator adds does not count
        c.store.seed_entity(Entity("url", f"{B}/another", trust="analyst", sources=["input"]))
    assert "limit" not in (await _open(gw, f"{B}/another")).get("error", "")
    assert "limit" in (await _open(gw, f"{B}/third"))["error"]
    now[0] += 3601
    assert "limit" not in (await _open(gw, f"{B}/third")).get("error", "")


# ----------------------------------------------------------------- F8: a missing page that a sender claims
async def test_a_missing_page_is_not_taken_from_an_archive(known) -> None:  # noqa: F811
    gw, opener, pages = known
    said, ran, both = f"{B}/said", f"{B}/ran", f"{B}/both"
    with opener() as c:
        for n, url in enumerate((said, both)):
            c.store.add_evidence(Evidence(f"{n}" * 64, "web.page", url, "text/html", 1))
            with c.store.tx() as x:
                x.execute("UPDATE evidence SET note = 'imported:web.page: HTTP 404, not_found' WHERE url = ?",
                          (url,))
        c.store.start_run("theirs", "gui", ran, f"url:{ran}", "direct", ["web.page"])
        c.store.finish_run("theirs", "ok", {"results": [{
            "module": "web.page", "outcome": "nothing",
            "notes": [{"message": "There is no page at this address. HTTP 404"}]}]})
        c.store.audit_append("gui", "run.start", {"run_id": "theirs"})
        c.store.set_settings({"imported": {"at": time.time(), "sha256": "0" * 64, "missing_evidence": 0},
                              "evidence_marked": True})
        c.store.audit_append("gui", "case.import", {})
        assert [c.store.missing_page([u]) for u in (said, ran, both)] == [0, 0, 0]
    assert (await _open(gw, both))["data"]["access"] == "not_found"                 # opened here
    [f] = (await _record(gw, facts=[_fact("nothing there", sources=[said, ran, both])]))["facts"]
    assert f["source_missing"] == [both]


# ------------------------------------------------------------------------------- F9: cases that AIs make
async def test_ais_make_only_so_many_cases_a_day(make_gw, monkeypatch) -> None:
    monkeypatch.setattr("osint_os.ai.policy.MAX_AI_CASES", 2)
    gw = make_gw()
    api.create_case("mine").close()
    for name, actor in (("a", AI), ("b", "ai:openai")):
        assert (await gw.call(actor, "case_create", {"name": name}))["ok"]
    res = await gw.call(AI, "case_create", {"name": "c"})
    assert not res["ok"] and "2 cases in the last 24 hours" in res["error"]
    with api.open_case("a") as c:
        c.store.set_settings({"created": time.time() - 90_000})
    assert (await gw.call(AI, "case_create", {"name": "c"}))["ok"]


@pytest.mark.parametrize("value", ["ai:", "gui", 5, None, "mcp:x\nSYSTEM", ["mcp:x"]])
def test_who_wrote_the_description_is_one_of_ours_or_nobody(make_case, opener, value) -> None:
    make_case("c1")
    with opener("c1") as c:
        c.store.set_settings({"description_by": value})
        assert c.settings["description_by"] == ""
