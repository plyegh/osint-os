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


INFRA = {m.name: m for m in (
    _module("infra.crtsh_cert", "certificate"), _module("infra.internetdb", "ip"),
    _module("infra.gleif", "organization"), _module("infra.hashlookup", "hash"), _module("t.mail", "email"),
    _module("infra.rdap", "domain"))}


@pytest.fixture
def shop(case) -> Case:
    """A domain that the investigator entered, and what the modules said about it."""
    case.registry = INFRA
    put(case, "domain:shop.example", trust="analyst")
    ran(case, "domain:shop.example", "infra.rdap")
    return case


def test_what_stands_behind_a_domain(shop) -> None:
    for i, day in enumerate(("2024-01-01T00:00:00", "2026-01-01T00:00:00Z", "2025-01-01")):
        put(shop, f"certificate:crt.sh:{i}", not_before=day)
        link(shop, f"certificate:crt.sh:{i}", "issued_for", "domain:shop.example")
    link(shop, "certificate:crt.sh:1", "issued_for", "domain:www.shop.example")
    link(shop, "domain:shop.example", "resolves_to", "ip:93.184.216.34")
    link(shop, "domain:shop.example", "resolves_to", "ip:104.16.1.1")          # Cloudflare
    link(shop, "domain:shop.example", "resolves_to", "ip:93.184.216.35")
    link(shop, "ip:93.184.216.35", "belongs_to", put(shop, "asn:AS1", name="FASTLY, US"))
    link(shop, "domain:shop.example", "resolves_to", "ip:10.0.0.7")
    link(shop, "domain:shop.example", "registered_by", "organization:Shop Ltd", role="registrant")
    link(shop, "domain:shop.example", "registered_by", "organization:Names Inc", role="registrar")
    link(shop, put(shop, "hash:" + "ab" * 32, kind="favicon"), "derived_from", "url:https://shop.example/f.ico")
    for h in ("ab" * 16, "cd" * 20, "ef" * 32):
        link(shop, f"hash:{h}", "derived_from", "file:a.pdf")
    link(shop, "url:https://shop.example/", "mentions", "organization:124-81-00998", role="business_number")
    ran(shop, "url:https://shop.example/", "web.page")
    got = leads(shop, web=True)
    assert [(x["entity_id"], x["why"], x.get("from")) for x in got["leads"]] == [
        ("organization:Shop Ltd", "registered_by", "domain:shop.example"),
        ("certificate:crt.sh:1", "certificate_of", "domain:shop.example"),
        ("ip:93.184.216.34", "address_of", "domain:shop.example"),
        ("hash:" + "ef" * 32, "derived_from", "file:a.pdf")]
    assert got["left_out"] == {"more_certificates": 2, "shared_addresses": 2, "service_contacts": 1,
                               "site_icons": 2, "more_hashes": 2, "nothing_fits": 4}    # also 10.0.0.7
    ran(shop, "certificate:crt.sh:1", "infra.crtsh_cert")
    got = leads(shop, web=True)
    assert not any("certificate" in x for x in ids(got)) and got["left_out"]["more_certificates"] == 2


def test_many_addresses_are_cut_and_counted(shop) -> None:
    for i in range(25):
        link(shop, "domain:shop.example", "resolves_to", f"ip:93.184.216.{i + 1}")
    got = leads(shop, web=True, limit=100)
    assert got["total"] == len(got["leads"]) == 10 and got["left_out"]["more_of_one_kind"] == 15


def test_mailboxes_of_registrars_and_hosts_are_no_leads(shop) -> None:
    dom = "domain:shop.example"
    link(shop, dom, "registered_by", "email:abuse@names.example", role="abuse")
    link(shop, "netblock:93.184.216.0/24", "registered_by", "email:kim@host.example", role="technical")
    link(shop, dom, "registered_by", "email:owner@shop.example", role="registrant")
    link(shop, dom, "has_email", "email:hostmaster@shop.example", via="soa")
    link(shop, dom, "has_email", "email:admin@dns.example", via="soa")
    link(shop, dom, "has_email", "email:x1@reports.example", via="dmarc")
    link(shop, dom, "has_email", "email:kim.shop@gmail.com", via="soa")     # the owner's own
    link(shop, "url:https://shop.example/", "mentions", "email:admin@shop.example", certainty="one_way")
    link(shop, "url:https://shop.example/", "hosted_on", dom)
    link(shop, dom, "has_email", "email:admin@shop.example", via="soa")
    ran(shop, "url:https://shop.example/", "web.page")
    link(shop, dom, "name_server", "domain:ns1.dns.example")
    link(shop, "domain:other.example", "subdomain_of", dom)
    got = leads(shop, web=True)
    assert ids(got) == ["email:owner@shop.example", "email:admin@shop.example", "domain:other.example",
                        "email:kim.shop@gmail.com", "domain:ns1.dns.example"]
    assert got["left_out"]["service_contacts"] == 5
    put(shop, "email:abuse@names.example", trust="analyst")                         # asked for by name
    assert ids(leads(shop, web=True))[0] == "email:abuse@names.example"


def test_an_archived_page_is_one_lead(shop) -> None:
    def copy(day: str, path: str) -> str:
        live = f"url:https://shop.example{path}"
        old = f"url:https://web.archive.org/web/{day}/https://shop.example{path}"
        link(shop, live, "archived_as", old)
        link(shop, live, "hosted_on", "domain:shop.example")
        return old
    copy("20160101000000", "/contact")
    newest = copy("20180101000000", "/contact")
    root = copy("20170101000000", "/")
    ran(shop, "url:https://shop.example/", "web.page")
    got = leads(shop, web=True)["leads"]
    assert got == [
        {"entity_id": "url:https://shop.example/contact", "why": "page_of", "from": "domain:shop.example",
         "try": ["open_page"], "older_copy": newest.removeprefix("url:")},
        {"entity_id": root, "why": "older_copy_of", "from": "url:https://shop.example/",
         "try": ["open_page"]}]
    # what the old page names belongs to the subject's own page
    link(shop, root, "mentions", "email:kim@mail.example", certainty="one_way")
    ran(shop, root, "web.page")
    got = leads(shop, web=True)["leads"]
    assert [x["entity_id"] for x in got] == ["email:kim@mail.example", "url:https://shop.example/contact"]
    # a site that refused us is not read by way of the archive either
    ran(shop, "url:https://shop.example/contact", "web.page", "failed", "blocked", NOTES["login"])
    got = leads(shop, web=True)
    assert ids(got) == ["email:kim@mail.example"] and got["left_out"]["login"] == 1


def test_an_account_that_several_pages_claim(case) -> None:
    ran(case, "username:kim", "t.name")
    for claimed in ("https://a.example/", ["https://a.example/", "https://b.example/"]):
        put(case, "account:https://keybase.io/kim", source="person.keybase", claimed_by=claimed)
        assert ids(leads(case, web=True)) == ["account:https://keybase.io/kim"]


def test_five_thousand_certificates_and_copies(shop) -> None:
    with shop.store.tx():
        for i in range(2500):
            link(shop, f"certificate:crt.sh:{i}", "issued_for", f"domain:s{i % 50}.shop{i % 40}.example")
            link(shop, f"url:https://shop.example/{i}", "archived_as",
                 f"url:https://web.archive.org/web/20160101000000/https://shop.example/{i}")
    began = time.perf_counter()
    got = leads(shop, web=True, limit=100)
    assert time.perf_counter() - began < 3 and got["left_out"]["more_certificates"] == 2460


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


def test_a_link_that_is_not_in_the_case_has_its_older_copy(shop) -> None:
    live = "https://other.example/contact"
    old = f"https://web.archive.org/web/20250101000000/{live}"
    put(shop, f"url:{old}")
    got = leads(shop, web=True, offers=[Offer(live, "url:https://shop.example/")])["leads"]
    [row] = [x for x in got if "other.example" in x["entity_id"]]
    assert (row["entity_id"], row["older_copy"], row["not_in_case"]) == (f"url:{live}", old, True)
    # also when that copy was read: the page of today is still left to look at
    ran(shop, f"url:{old}", "web.page")
    link(shop, f"url:{live}", "archived_as", f"url:{old}")
    [row] = [x for x in leads(shop, web=True)["leads"] if "other.example" in x["entity_id"]]
    assert row["older_copy"] == old and row["older_copy_read"] is True


def test_a_sender_does_not_decide_what_only_keeps_a_domain_running() -> None:
    from osint_os.core.leads import _of_sender, _service
    r = {"src": "domain:a.example", "dst": "email:x@b.example", "kind": "has_email",
         "attrs": {"via": "soa", "other_sightings": {"imported:t": {"via": "page"}}}}
    assert _service(r) and not _service(_of_sender(r))
