"""Key findings about web sites (core/site_findings.py): facts, each with its innocent explanation."""
from __future__ import annotations

import datetime as dt
import time

import pytest

from osint_os.core.case import Case
from osint_os.core.entities import Entity, Evidence, Relation
from osint_os.core.export import export_case
from osint_os.core.findings import describe, findings, set_status
from osint_os.core.importer import import_case

KINDS = {"same_business_number", "shared_certificate", "young_domain", "shared_ip", "same_favicon",
         "same_picture"}
LOOKED = dt.datetime(2026, 12, 29, 12, tzinfo=dt.UTC).timestamp()


@pytest.fixture
def case(tmp_path, cfg):
    with Case.create(tmp_path / "cases", "s", config=cfg) as c:
        yield c


def put(c: Case, eid: str, **attrs) -> str:
    kind, _, value = eid.partition(":")
    e = Entity(kind, value, attrs=attrs, sources=["t"])
    c.store.upsert_entity(e)
    return e.id


def link(c: Case, a: str, kind: str, b: str, **attrs) -> None:
    for x in (a, b):
        if c.store.get_entity(x) is None:
            put(c, x)
    c.store.upsert_relation(Relation(a, b, kind, "t", attrs))


def of(c: Case, kind: str) -> list[dict]:
    return [f for f in findings(c) if f["kind"] == kind]


def registered(c: Case, name: str, day: object, *looks: float) -> None:
    put(c, f"domain:{name}", rdap={"events": {"registration": day}})
    for i, at in enumerate(looks or (LOOKED,)):
        sha, size = c.files.put(f"{name}{i}".encode())
        c.store.add_evidence(Evidence(sha, "infra.rdap", size=size, retrieved_at=at,
                                      entity_ids=[f"domain:{name}"]))


def test_a_young_domain(case) -> None:
    registered(case, "new.example", "2026-11-24T08:40:51Z")
    registered(case, "edge.example", "2026-09-30")                      # 90 days
    registered(case, "old.example", "2016-03-14T02:11:09Z")
    registered(case, "future.example", "2027-03-14")
    for n, odd in enumerate((None, 5, "soon", "2026-13-41", ["x"])):
        registered(case, f"odd{n}.example", odd)
    put(case, "domain:odd.example", rdap="x")
    [f] = of(case, "young_domain")
    assert f["params"] == {"domain": "new.example", "registered": "2026-11-24", "days": 35}
    assert f["severity"] == "check" and f["module"] == "infra.rdap" and len(f["evidence"]) == 1
    # a second look later does not change what was seen at the first
    set_status(case, f["id"], "confirmed", "cli")
    registered(case, "new.example", "2026-11-24T08:40:51Z", LOOKED, LOOKED + 200 * 86400)
    [again] = of(case, "young_domain")
    assert (again["id"], again["status"], again["params"]["days"]) == (f["id"], "confirmed", 35)


def test_one_certificate_for_several_sites(case) -> None:
    for i, day in ((1, "2026-01-01T00:00:00"), (2, "2026-04-01T00:00:00Z")):       # renewed: one finding
        put(case, f"certificate:crt.sh:{i}", names=["a.example", "*.b.example"], not_before=day)
        link(case, f"certificate:crt.sh:{i}", "issued_for", "domain:www.a.example")
    # one name at two registries; a service with its own name on it; a host of many
    put(case, "certificate:own", names=["shop.com", "www.shop.co.kr"])
    put(case, "certificate:cdn", names=["sni.cloudflaressl.com", "c.example"])
    put(case, "certificate:many", names=[f"m{i}.example" for i in range(11)])
    put(case, "certificate:cut", names=["d.example", "e.example"], site_count=40)
    for n, x in (("own", "shop.com"), ("cdn", "c.example"), ("many", "m1.example"), ("cut", "d.example")):
        link(case, f"certificate:{n}", "issued_for", f"domain:{x}")
    [f] = of(case, "shared_certificate")
    assert f["params"] == {"domains": ["a.example", "b.example"], "certificate": "crt.sh:2",
                           "since": "2026-04-01"}
    assert f["entity_id"] == "certificate:crt.sh:2" and f["severity"] == "check"


def test_one_address_for_several_sites(case) -> None:
    ip = "ip:93.184.216.34"
    link(case, "domain:a.example", "resolves_to", ip)
    link(case, "domain:vps77.host.example", "resolves_to", ip)          # the host's name for the machine
    assert of(case, "shared_ip") == []
    link(case, "domain:www.b.example", "resolves_to", ip)
    link(case, "domain:mx.example", "resolves_to", ip)
    link(case, "domain:a.example", "mail_handled_by", "domain:mx.example")
    [f] = of(case, "shared_ip")
    assert f["params"] == {"domains": ["a.example", "b.example"], "ips": ["93.184.216.34"]}
    assert f["severity"] == "info" and f["entity_id"] == ip
    for d in ("a", "b"):                    # a CDN by its address and by the name of its network
        link(case, f"domain:{d}.example", "resolves_to", "ip:104.16.1.1")
        link(case, f"domain:{d}.example", "resolves_to", "ip:93.184.216.99")
    link(case, "ip:93.184.216.99", "belongs_to", put(case, "asn:AS1", name="AKAMAI-AS"))
    assert len(of(case, "shared_ip")) == 1 and of(case, "shared_ip")[0]["params"] == f["params"]
    for i in range(10):                     # a server of many customers says nothing
        link(case, f"domain:other{i}.example", "resolves_to", ip)
    assert of(case, "shared_ip") == []


def test_the_same_icon(case) -> None:
    icon = put(case, "hash:" + "ab" * 32, kind="favicon")
    link(case, icon, "derived_from", "url:https://a.example/favicon.ico")
    link(case, icon, "derived_from", "url:https://www.a.example/i.png")
    link(case, "hash:" + "cd" * 32, "derived_from", "url:https://z.example/x.pdf")
    assert of(case, "same_favicon") == []
    link(case, icon, "derived_from", "url:https://b.example/favicon.ico")
    [f] = of(case, "same_favicon")
    assert f["params"] == {"domains": ["a.example", "b.example"]} and f["entity_id"] == icon
    for i in range(10):
        link(case, icon, "derived_from", f"url:https://c{i}.example/favicon.ico")
    assert of(case, "same_favicon") == []           # the icon of a program


def shown(c: Case, picture: str, address: str, *pages: str, **attrs) -> str:
    """A picture that open_page took from ``address``, where these pages show it."""
    link(c, picture, "derived_from", f"url:{address}")
    for p in pages:
        link(c, f"url:{p}", "links_to", f"url:{address}", **(attrs or {"certainty": "one_way"}))
    return picture


def alike(c: Case, a: str, b: str, far: int) -> None:
    link(c, *sorted((a, b))[:1], "links_to", max(a, b), role="looks_alike", distance=far)


CDN = "https://cdn.example.net/1.jpg"


def test_the_same_picture_on_pages_of_two_sites(case) -> None:
    cup = shown(case, "image:cup.jpg", CDN, "https://a.example/p", "https://www.a.example/q")
    # the host of the picture, a visitor's link, a redirect and a copy in an archive are no second site
    link(case, "url:https://b.example/talk", "links_to", f"url:{CDN}", via="visitor_link")
    link(case, "url:https://c.example/r", "links_to", f"url:{CDN}", redirect=True)
    shown(case, cup, CDN, "https://web.archive.org/web/20250101000000/https://a.example/p")
    shown(case, cup, "https://nobody.example/shown-nowhere.jpg")
    assert of(case, "same_picture") == []
    sha, size = case.files.put(b"page")
    case.store.add_evidence(Evidence(sha, "web.page", size=size, entity_ids=["url:https://b.example/x"]))
    shown(case, cup, "https://b.example/i/9.jpg", "https://b.example/x")
    [f] = of(case, "same_picture")
    assert f["params"] == {"file": "cup.jpg", "domains": ["a.example", "b.example"]}
    assert (f["entity_id"], f["severity"], f["evidence"]) == (cup, "info", [sha])
    assert "The same picture was taken from pages of a.example, b.example: cup.jpg. " in describe(f)
    assert "여러 사이트의 페이지에 같은 사진이 있음: a.example, b.example (cup.jpg)." in describe(f, "ko")
    for i in range(9):
        shown(case, cup, CDN, f"https://c{i}.example/")
    assert of(case, "same_picture") == []                       # everybody has it


def test_copies_of_a_picture_give_one_finding(case) -> None:
    a = shown(case, "image:a.jpg", "https://a.example/1.jpg", "https://a.example/")
    b = shown(case, "image:b.jpg", CDN, "https://b.example/")
    small = shown(case, "image:c.jpg", "https://b.example/s.jpg", "https://b.example/")
    own = put(case, "image:own.jpg")
    alike(case, a, b, 4)
    alike(case, b, small, 1)
    [f] = of(case, "same_picture")
    assert f["params"] == {"file": "a.jpg", "domains": ["a.example", "b.example"], "distance": 4}
    assert "Nearly the same picture" in describe(f) and "(distance 4 of 64)" in describe(f)
    assert "거의 같은 사진이 있음" in describe(f, "ko") and "차이 64 중 4" in describe(f, "ko")
    assert of(case, "looks_alike") == []
    set_status(case, f["id"], "confirmed", "cli")
    alike(case, own, a, 2)                                      # the investigator's own: said as before
    assert [x["params"]["other"] for x in of(case, "looks_alike")] == ["own.jpg"]
    assert of(case, "same_picture")[0]["status"] == "confirmed"
    # the same site twice stays a look-alike
    d = shown(case, "image:d.jpg", "https://d.example/1.jpg", "https://d.example/")
    e = shown(case, "image:e.jpg", "https://d.example/2.jpg", "https://d.example/")
    alike(case, d, e, 0)
    assert len(of(case, "same_picture")) == 1 and len(of(case, "looks_alike")) == 2


def test_the_same_picture_of_an_imported_case(case, tmp_path) -> None:
    a = shown(case, "image:a.jpg", "https://a.example/1.jpg", "https://a.example/")
    b = shown(case, "image:b.jpg", CDN, "https://b.example/")
    alike(case, a, b, 0)
    with _imported(case, tmp_path) as c:
        assert of(c, "same_picture")[0]["params"]["checked_here"] is False
        shown(c, a, "https://a.example/1.jpg", "https://a.example/")
        shown(c, b, CDN, "https://b.example/")
        assert of(c, "same_picture")[0]["params"]["checked_here"] is False   # compared by the sender only
        shown(c, a, CDN, "https://b.example/")
        assert "checked_here" not in of(c, "same_picture")[0]["params"]


def test_the_same_business_number(case) -> None:
    org = "organization:124-81-00998"
    link(case, "url:https://a.example/", "mentions", org, role="business_number")
    link(case, "url:https://shop.a.example/", "mentions", org, role="business_number")
    link(case, "url:https://news.example/1", "mentions", org)            # somebody else writes about it
    assert of(case, "same_business_number") == []
    link(case, "url:https://web.archive.org/web/20250101000000/https://b.example/x", "mentions", org,
         role="business_number")
    [f] = of(case, "same_business_number")
    assert f["params"] == {"number": "124-81-00998", "domains": ["a.example", "b.example"], "count": 2}
    assert not any(f["params"]["type"] == "organization" for f in of(case, "contacts"))


def _all(case: Case) -> None:
    registered(case, "a.example", "2026-11-24T08:40:51Z")
    put(case, "certificate:x", names=["a.example", "b.example"], not_before="2026-11-24T00:00:00")
    link(case, "certificate:x", "issued_for", "domain:a.example")
    icon = put(case, "hash:" + "ab" * 32, kind="favicon")
    for d in ("a", "b"):
        link(case, f"domain:{d}.example", "resolves_to", "ip:93.184.216.34")
        link(case, icon, "derived_from", f"url:https://{d}.example/favicon.ico")
        link(case, f"url:https://{d}.example/", "mentions", "organization:124-81-00998",
             role="business_number")
        shown(case, "image:cup.jpg", CDN, f"https://{d}.example/")


def test_texts_state_the_fact_and_judge_nobody(case) -> None:
    _all(case)
    rows = [f for f in findings(case) if f["kind"] in KINDS]
    assert {f["kind"] for f in rows} == KINDS
    for f in rows:
        for lang in ("en", "ko"):
            said = describe(f, lang)
            assert "a.example" in said and "{" not in said and "None" not in said
            assert not any(w in said.lower() for w in ("scam", "fraud", "fake", "사기", "사칭", "가짜"))
    many = {**next(f for f in rows if f["kind"] == "same_business_number")}
    many["params"] = {**many["params"], "count": 7}
    assert "and 5 more" in describe(many) and "외 5곳" in describe(many, "ko")
    for fmt in ("md", "html", "json"):
        assert "124-81-00998" in case.report(fmt).read_text()


def test_of_an_imported_case_it_says_so(case, tmp_path) -> None:
    _all(case)
    archive = export_case(case, tmp_path / "x.tar.zst")
    name = import_case(tmp_path / "cases", archive, name="theirs", actor="gui")
    with Case.open(tmp_path / "cases", name, config=case.config) as c:
        rows = [f for f in findings(c) if f["kind"] in KINDS]
        assert len(rows) == 6 and all(f["params"]["checked_here"] is False for f in rows)
        icon, number = "hash:" + "ab" * 32, "organization:124-81-00998"
        for d in ("a", "b"):                # one side alone proves nothing about the other
            rows = [f for f in findings(c) if f["kind"] in KINDS]
            assert len(rows) == 6 and all(f["params"]["checked_here"] is False for f in rows)
            link(c, "certificate:x", "issued_for", f"domain:{d}.example")
            link(c, f"domain:{d}.example", "resolves_to", "ip:93.184.216.34", rdtype="A")
            link(c, icon, "derived_from", f"url:https://{d}.example/favicon.ico")
            link(c, f"url:https://{d}.example/", "mentions", number, role="business_number")
            shown(c, "image:cup.jpg", CDN, f"https://{d}.example/")
        ours = {f["kind"] for f in findings(c) if "checked_here" not in f["params"]}
        assert ours & KINDS == KINDS - {"young_domain"}


def _imported(case: Case, tmp_path) -> Case:
    name = import_case(tmp_path / "cases", export_case(case, tmp_path / "y.tar.zst"), name="y", actor="gui")
    return Case.open(tmp_path / "cases", name, config=case.config)


def test_what_a_sender_says_of_an_address_stays_the_sender_s(case, tmp_path) -> None:
    ip = "ip:93.184.216.34"
    link(case, "domain:a.example", "resolves_to", ip, rdtype="A",
         other_sightings={"infra.x": {"made": "up"}, "y": 5})
    link(case, "domain:b.example", "resolves_to", ip, via="urlscan", seen="2026-01-01")
    with _imported(case, tmp_path) as c:
        link(c, "domain:a.example", "resolves_to", ip, via="urlscan", seen="2015-01-01")
        link(c, "domain:b.example", "resolves_to", ip, via="internetdb", observed=True)
        by = {r["src"]: r["attrs"] for r in c.store.relations()}
        assert by["domain:a.example"] == {"via": "urlscan", "seen": "2015-01-01", "other_sightings": {
            "imported:t": {"rdtype": "A"}, "imported:infra.x": {"made": "up"}}}
        assert of(c, "shared_ip")[0]["params"]["checked_here"] is False
        link(c, "domain:b.example", "resolves_to", ip, rdtype="A")
        assert "checked_here" not in of(c, "shared_ip")[0]["params"]
        with _imported(c, tmp_path / "again") as again:         # everything is the last sender's now
            assert of(again, "shared_ip")[0]["params"]["checked_here"] is False


def test_the_names_of_a_sender_s_certificate_go_when_it_was_read_here(case, tmp_path) -> None:
    put(case, "certificate:x", names=["a.example", "b.example"], site_count=40, san_dns_count=2)
    link(case, "certificate:x", "issued_for", "domain:a.example")
    with _imported(case, tmp_path) as c:
        put(c, "certificate:x", names=["a.example"])
        a = c.store.get_entity("certificate:x")["attrs"]
        assert a == {"names": ["a.example"]}


def test_a_name_that_only_the_address_says_does_not_count(case) -> None:
    ip = "ip:93.184.216.34"
    link(case, "domain:evil.example", "resolves_to", ip, rdtype="A")
    for says in ({"via": "ptr", "forward_confirmed": False}, {"via": "ptr"},
                 {"via": "internetdb", "observed": True}, {"via": "shodan", "observed": True}):
        link(case, "domain:shop.example", "resolves_to", ip, **says)
        assert of(case, "shared_ip") == []
    # an older answer to the name, behind the others
    case.store.upsert_relation(Relation("domain:shop.example", ip, "resolves_to", "infra.otx_pdns",
                                        {"via": "otx-pdns", "rdtype": "A", "last_seen": "2025-01-01"}))
    assert of(case, "shared_ip")[0]["params"]["domains"] == ["evil.example", "shop.example"]
    link(case, "domain:c.example", "resolves_to", "ip:93.184.216.35", via="ptr", forward_confirmed=True)
    link(case, "domain:d.example", "resolves_to", "ip:93.184.216.35", via="urlscan", seen="2025-01-01")
    assert len(of(case, "shared_ip")) == 2


def test_a_site_whose_name_only_sounds_like_a_cdn_is_shown(case) -> None:
    put(case, "certificate:x", names=["shop.com", "bunnyshop.com", "sni.cloudflaressl.com"])
    link(case, "certificate:x", "issued_for", "domain:shop.com")
    assert of(case, "shared_certificate")[0]["params"]["domains"] == ["bunnyshop.com", "shop.com"]


def test_mailboxes_of_hosts_come_last_among_the_contacts(case) -> None:
    for m in ("abuse@a.example", "admin@a.example", "zoe@a.example"):
        put(case, f"email:{m}")
    assert of(case, "contacts")[0]["params"]["values"] == [
        "zoe@a.example", "admin@a.example", "abuse@a.example"]


def test_five_thousand_items(case) -> None:
    with case.store.tx():
        for i in range(2500):
            link(case, f"certificate:crt.sh:{i}", "issued_for", f"domain:s{i}.example")
            link(case, f"domain:s{i}.example", "resolves_to", f"ip:93.184.{i % 200}.{i % 7 + 1}")
    began = time.perf_counter()
    findings(case)
    assert time.perf_counter() - began < 3
