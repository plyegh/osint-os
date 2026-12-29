"""What nobody has looked at yet (``core/leads.py``, tool ``leads``)."""

from __future__ import annotations

import time

import pytest

from osint_os.core.case import Case
from osint_os.core.entities import Entity, Evidence, Relation
from osint_os.core.export import export_case
from osint_os.core.importer import import_case
from osint_os.core.leads import Offer, leads, platform_page
from osint_os.core.module import Module
from osint_os.core.registry import default_registry
from osint_os.core.webpage import NOTES, VISITOR


def _module(name: str, *types: str, **kw) -> type[Module]:
    kw = {"hosts": ("api.example.net",), "description": "x", "title": "x", "category": "person", **kw}
    return type("M", (Module,), {"name": name, "input_types": frozenset(types), **kw})


REGISTRY = {
    m.name: m
    for m in (
        _module("t.name", "username"),
        _module("t.dns", "username", "domain", resolves_target=True),
        _module("t.key", "username", "email", requires_secrets=("k",)),
        _module("t.gone", "email", requires_bins=("no-such",)),
        _module("t.visit", "domain", level="direct"),
        _module("t.domain", "domain"),
        _module("t.local", "email", hosts=()),
        _module("media.exif", "image", "file", hosts=()),
        _module("media.email_file", "file", hosts=()),
        _module("t.web_links", "url", "image"),
    )
}


@pytest.fixture
def case(isolated_env, cfg):
    with Case.create(isolated_env / "cases", "c1", scope=[], config=cfg, registry=REGISTRY) as c:
        put(c, "username:kim", trust="analyst")
        yield c


def put(c: Case, eid: str, *, trust: str = "untrusted", source: str = "t", **attrs) -> str:
    kind, _, value = eid.partition(":")
    e = Entity(kind, value, attrs=attrs, sources=[source], trust=trust)
    c.store.upsert_entity(e)
    return e.id


def link(c: Case, a: str, kind: str, b: str, **attrs) -> None:
    for x in (a, b):
        if c.store.get_entity(x) is None:
            put(c, x)
    c.store.upsert_relation(Relation(a, b, kind, "t", attrs))


def ran(c: Case, eid: str, module: str, outcome: str = "found", code: str = "", message: str = "") -> None:
    run = f"r{time.time_ns()}"
    c.store.start_run(run, "mcp:claude", eid, eid, "direct", [module])
    c.store.audit_append(
        "mcp:claude",
        "module.error" if outcome == "failed" else "module.finish",
        {"run_id": run, "module": module, "code": code, "message": message},
    )
    c.store.finish_run(
        run, "ok", {"results": [{"module": module, "outcome": outcome, "notes": [], "code": code}]}
    )


def ran_here(c: Case, eid: str, module: str, *how: str) -> None:
    """As the engine does it: with an entry in the audit log at the start."""
    ran(c, eid, module, *how)
    c.audit_event("mcp:claude", "run.start", {"run_id": c.store.runs()[-1]["id"]})


def ids(got: dict) -> list[str]:
    return [x["entity_id"] for x in got["leads"]]


OWN, SITE, SAME = (
    "account:https://github.com/kim",
    "url:https://kim.example.org/",
    "account:https://forum.example.net/kim",
)


def test_what_the_subject_names_comes_before_the_same_name(case) -> None:
    link(case, "username:kim", "has_account", SAME, via="maigret")
    link(case, "username:kim", "has_account", OWN, certainty="both_ways")
    link(case, OWN, "links_to", SITE, certainty="one_way")
    link(case, SITE, "mentions", "email:kim@example.org")
    link(case, "url:https://fan.example.net/", "links_to", OWN, certainty="one_way")
    link(case, SAME, "links_to", "url:https://other.example.net/", certainty="one_way")
    put(case, "url:https://alone.example.net/")
    ran(case, "username:kim", "t.name")
    got = leads(case, web=True)
    assert ids(got) == [
        OWN,
        SITE,
        "url:https://fan.example.net/",
        SAME,
        "url:https://other.example.net/",
        "url:https://alone.example.net/",
    ]
    assert got["leads"][1] == {"entity_id": SITE, "why": "linked_from", "from": OWN, "try": ["open_page"]}
    assert [x["why"] for x in got["leads"]] == [
        "both_ways",
        "linked_from",
        "links_to",
        "same_name",
        "linked_from",
        "in_case",
    ]
    # the e-mail address: one module needs a key, one is not installed, one asks nobody
    assert got["left_out"] == {"nothing_fits": 1} and got["total"] == 6
    assert ids(leads(case, web=True, limit=2)) == [OWN, SITE]


def test_what_was_looked_at_is_no_lead(case) -> None:
    put(case, SITE)
    put(case, "account:https://kim.example.org/")  # the same page
    put(case, "domain:example.org")
    assert ids(leads(case, web=True)) == [
        "username:kim",
        "account:https://kim.example.org/",
        "domain:example.org",
    ]
    ran(case, SITE, "web.page")
    ran(case, "username:kim", "t.name", "nothing")
    ran(case, "domain:example.org", "t.domain", "not_checked")
    assert ids(leads(case, web=True)) == ["domain:example.org"]
    ran(case, "domain:example.org", "t.domain", "failed", "timeout")
    assert leads(case, web=True)["leads"][0]["failed_before"] == "timeout"
    ran(case, "domain:example.org", "t.domain")
    assert leads(case, web=True) == {"total": 0, "leads": [], "left_out": {}}


def test_only_what_an_ai_may_run_is_offered(case) -> None:
    put(case, "username:lee")
    put(case, "domain:example.org")
    put(case, SITE)
    got = {x["entity_id"]: x["try"] for x in leads(case, web=True)["leads"]}
    assert got["username:lee"] == ["t.dns", "t.name"] and got["domain:example.org"] == [
        "open_page",
        "t.dns",
        "t.domain",
    ]
    res = leads(case, web=False)
    got = {x["entity_id"]: x["try"] for x in res["leads"]}
    assert got == {
        "username:kim": ["t.dns", "t.name"],
        "username:lee": ["t.name"],
        "domain:example.org": ["t.domain"],
    }
    assert res["left_out"] == {"needs_ai_web": 1}
    put(case, "image:a.jpg")
    put(case, "file:letter.eml")
    put(case, "file:a.pdf")
    got = {x["entity_id"]: x["try"] for x in leads(case, web=False, images=True)["leads"]}
    assert got["image:a.jpg"] == ["look", "media.exif"] and got["file:a.pdf"] == ["media.exif"]
    assert got["file:letter.eml"] == ["media.email_file", "media.exif"]
    case.audit_event(
        "mcp:claude", "ai.tool", {"tool": "look", "args": {"picture": "image:a.jpg"}}, "ok, picture x"
    )
    assert "image:a.jpg" not in ids(leads(case, web=False, images=True))


def test_what_is_left_out_is_counted(case) -> None:
    for how in ("login", "captcha", "blocked"):
        put(case, f"url:https://{how}.example.net/x")
        ran(case, f"url:https://{how}.example.net/x", "web.page", "failed", "blocked", NOTES[how])
    link(case, "username:kim", "has_account", SAME)
    link(case, SAME, "links_to", "url:https://theirs.example.net/", certainty="both_ways")
    case.add_note(SAME, "[someone_else] another Kim", "mcp:claude")
    for url in ("https://github.com/features", "https://docs.github.com/en/x", "https://x.com/"):
        put(case, f"url:{url}")
    put(case, "domain:gmail.com")
    put(case, "account:https://bad.example.net/kim")
    case.store.set_settings(
        {
            "finding:f1": "rejected",
            "finding-seen:f1": ["account:https://bad.example.net/kim"],
            "finding:f2": "confirmed",
            "finding-seen:f2": ["username:kim"],
        }
    )
    ran(case, "username:kim", "t.name")
    got = leads(case, web=True, visitors=3)
    assert got["left_out"] == {
        "login": 1,
        "captcha": 1,
        "blocked": 1,
        "someone_else": 1,
        "platform_pages": 4,
        "rejected_by_investigator": 1,
        "visitors": 3,
    }
    # what only somebody else names is not tied to the subject, but it is not hidden either
    assert got["leads"] == [
        {"entity_id": "url:https://theirs.example.net/", "why": "in_case", "try": ["open_page"]}
    ]
    case.add_note(SAME, "[likely] it is him after all", "mcp:claude")
    got = leads(case, web=True)
    assert ids(got) == [SAME, "url:https://theirs.example.net/"] and got["leads"][1]["from"] == SAME


def test_links_of_pages_that_were_read(case) -> None:
    ran(case, "username:kim", "t.name")
    link(case, "username:kim", "has_account", OWN, certainty="one_way")
    ran(case, OWN, "web.page")
    other = put(case, "url:https://news.example.net/")
    ran(case, other, "web.page")
    offers = [
        Offer("https://news.example.net/a", other),
        Offer("https://kim.example.org/", OWN, "my site"),
        Offer("https://github.com/pricing", OWN),
        Offer("https://news.example.net/", OWN),
        Offer("https://me.example.net/@kim", OWN, me=True),
        *(Offer(f"https://e{i}.example/", other) for i in range(30)),
    ]
    got = leads(case, web=True, offers=offers)
    assert got["leads"][0] == {
        "entity_id": "url:https://me.example.net/@kim",
        "why": "linked_from",
        "from": OWN,
        "try": ["open_page"],
        "not_in_case": True,
    }
    assert got["leads"][1]["text"] == "my site" and got["total"] == 22
    assert got["left_out"] == {"platform_pages": 1, "more_links_on_pages": 11}
    assert leads(case, web=False, offers=offers)["leads"] == []


def test_a_link_of_a_visitor_ties_nothing(case) -> None:
    ran(case, "username:kim", "t.name")
    link(case, "username:kim", "has_account", OWN, certainty="both_ways")
    link(case, OWN, "links_to", SITE, via=VISITOR)
    assert [x["why"] for x in leads(case, web=True)["leads"]] == ["both_ways", "in_case"]


def test_an_archive_hides_nothing_and_ranks_nothing(case, isolated_env, monkeypatch) -> None:
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 9e7)
    read, refused, away = (f"url:https://{x}.example.net/a" for x in ("read", "refused", "away"))
    for url in (SITE, read, refused, away):
        link(case, "username:kim", "links_to", url, certainty="both_ways")
    profile = put(case, "account:https://github.com/lee", github_id=5)
    photo = put(case, "image:a.jpg")
    ran(case, read, "web.page")
    ran(case, refused, "web.page", "failed", "blocked", NOTES["login"])
    ran(case, photo, "media.exif")
    case.audit_event("mcp:claude", "ai.tool", {"tool": "look", "args": {"picture": photo}}, "ok, picture x")
    case.audit_event("mcp:claude", "ai.tool", {"tool": "look", "args": ["x"]}, "ok, picture x")
    case.store.set_settings({"finding:" + "0" * 16: "rejected", "finding-seen:" + "0" * 16: [away]})
    assert ids(leads(case, web=True)) == ["username:kim", SITE]
    archive = export_case(case, isolated_env / "sent.tar.zst")
    monkeypatch.setattr(time, "time", real)
    name = import_case(isolated_env / "cases", archive, name="theirs", actor="gui")
    with Case.open(isolated_env / "cases", name, config=case.config, registry=REGISTRY) as c:
        assert all(r["started"] < time.time() for r in c.store.runs())
        put(c, "username:kim", trust="analyst")
        link(c, "url:https://new.example.net/", "links_to", "username:kim")
        got = leads(c, web=True, images=True)
        assert ids(got)[:2] == ["username:kim", "url:https://new.example.net/"] and got["left_out"] == {}
        assert set(ids(got)[2:]) == {SITE, read, refused, away, profile, photo}
        # what is done here counts, also with what the archive had
        ran_here(c, read, "web.page")
        ran_here(c, refused, "web.page", "failed", "blocked", NOTES["login"])
        c.audit_event("mcp:claude", "ai.tool", {"tool": "look", "args": {"picture": photo}}, "ok, picture x")
        c.audit_event("gui", "finding.status", {"id": "0" * 16})
        link(c, "username:kim", "links_to", SITE, certainty="one_way")
        got = leads(c, web=True, images=True)
        assert ids(got) == ["username:kim", SITE, "url:https://new.example.net/", profile]
        assert got["left_out"] == {"login": 1, "rejected_by_investigator": 1}


def test_a_name_of_a_button_does_not_make_a_page_read(case) -> None:
    for n, note in enumerate(("HTTP 403, login, after its JavaScript ran and these were pressed: \"x, ok\"",
                              "HTTP 200, ok, after its JavaScript ran", "HTTP status unknown, ok")):
        put(case, f"url:https://s{n}.example.net/")
        case.store.add_evidence(Evidence(f"{n}" * 64, "web.page", f"https://s{n}.example.net/", "text/html",
                                         note=f"web.page: {note}"))
    assert ids(leads(case, web=True)) == ["username:kim", "url:https://s0.example.net/"]


def test_a_very_large_case_is_cut_and_says_so(case, monkeypatch) -> None:
    monkeypatch.setattr("osint_os.core.leads.MAX_ITEMS", 3)
    for i in range(5):
        put(case, f"url:https://s{i}.example.net/")
    got = leads(case, web=True)
    assert got["left_out"] == {"more_in_case": 3} and got["total"] == 3
    assert ids(got)[0] == "username:kim" and "url:https://s4.example.net/" in ids(got)


@pytest.mark.parametrize(
    ("url", "own"),
    [
        ("https://github.com/", True),
        ("https://github.com/features/actions", True),
        ("https://github.com/kim", False),
        ("https://github.com/kim/tool", False),
        ("https://www.youtube.com/watch?v=x", False),
        ("https://x.com/kim/status/1", False),
        ("https://kim.github.io/", False),
        ("https://gist.github.com/kim/1", False),
        ("https://help.x.com/a", True),
        ("https://kim.example.org/about", False),
        ("https://kim.medium.com/a", False),
    ],
)
def test_pages_of_a_big_site_about_itself(url, own) -> None:
    assert platform_page(url) is own


def test_five_thousand_items_and_the_real_modules(case) -> None:
    case.registry = default_registry()
    with case.store.tx():
        for i in range(5000):
            link(
                case,
                "username:kim" if i % 3 else OWN,
                "has_account" if i % 3 else "links_to",
                f"account:https://s{i}.example.net/kim" if i % 3 else f"url:https://s{i}.example.net/",
                **({} if i % 3 else {"certainty": "one_way"}),
            )
    began = time.perf_counter()
    got = leads(case, web=True, limit=100)
    took = time.perf_counter() - began
    assert got["total"] >= 5000 and got["leads"][0]["entity_id"] == "username:kim" and took < 3, took
    assert "person.github" in got["leads"][0]["try"] and "person.keyword_links" not in got["leads"][0]["try"]
