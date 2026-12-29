from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from osint_os.core.case import Case, validate_name
from osint_os.core.entities import Entity, Evidence, Relation
from osint_os.core.errors import CaseNotFound, InvalidCaseName
from osint_os.core.store import merge_attrs


def _mode(p: Path) -> int:
    return stat.S_IMODE(p.stat().st_mode)


@pytest.fixture
def case(tmp_path: Path, cfg) -> Case:
    c = Case.create(tmp_path / "cases", "demo", scope=["example.com"], config=cfg)
    yield c
    c.close()


def test_merge_attrs_rule() -> None:
    old = {"a": 1, "l": [1, 2], "keep": "x"}
    new = {"a": 2, "l": [2, 3], "n": True}
    assert merge_attrs(old, new) == {"a": 2, "l": [1, 2, 3], "keep": "x", "n": True}


def test_entity_merge(case: Case) -> None:
    s = case.store
    s.upsert_entity(Entity("domain", "Example.COM.", attrs={"x": [1], "y": "old"}, sources=["m1"],
                           tags=["t1"], first_seen=100, last_seen=200))
    d = s.upsert_entity(Entity("domain", "example.com", attrs={"x": [2], "y": "new"}, sources=["m2"],
                               tags=["t1", "t2"], first_seen=50, last_seen=150))
    assert d["id"] == "domain:example.com"
    assert d["attrs"] == {"x": [1, 2], "y": "new"}
    assert d["sources"] == ["m1", "m2"] and d["tags"] == ["t1", "t2"]
    assert (d["first_seen"], d["last_seen"]) == (50, 200)
    assert s.get_entity("domain:example.com") == d
    assert s.count("entities") == 1


def test_trust_never_downgraded(case: Case) -> None:
    case.store.upsert_entity(Entity("domain", "example.com", trust="analyst"))
    d = case.store.upsert_entity(Entity("domain", "example.com"))
    assert d["trust"] == "analyst"


def test_relations_unique(case: Case) -> None:
    s = case.store
    a, b = Entity("domain", "example.com"), Entity("ip", "93.184.215.14")
    s.upsert_entity(a)
    s.upsert_entity(b)
    s.upsert_relation(Relation(a.id, b.id, "resolves_to", source="m1", attrs={"k": [1]}))
    s.upsert_relation(Relation(a.id, b.id, "resolves_to", source="m2", attrs={"k": [2]}))
    rels = s.relations()
    assert len(rels) == 1 and rels[0]["attrs"] == {"k": [1, 2]} and rels[0]["source"] == "m1"


def test_relation_requires_entities(case: Case) -> None:
    import sqlite3
    with pytest.raises(sqlite3.IntegrityError):
        case.store.upsert_relation(Relation("domain:a.com", "domain:b.com", "links_to"))


def test_pragmas(case: Case) -> None:
    conn = case.store._conn
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
    assert conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] >= 1


def test_permissions(case: Case) -> None:
    sha, _ = case.files.put(b"hello")
    case.store.add_evidence(Evidence(sha256=sha, module="m", size=5))
    assert _mode(case.path.parent) == 0o700
    for d in (case.path, case.path / "evidence", case.path / "reports", case.path / "exports",
              case.files.path_for(sha).parent):
        assert _mode(d) == 0o700, d
    for f in case.path.rglob("*"):
        if f.is_file():
            assert _mode(f) == 0o600, f


def test_evidence_content_addressed_and_immutable(case: Case) -> None:
    sha, size = case.files.put(b"abc")
    p = case.files.path_for(sha)
    assert p == case.path / "evidence" / sha[:2] / sha and size == 3
    assert p.read_bytes() == b"abc"
    inode = os.stat(p).st_ino
    case.files.put(b"abc")
    assert os.stat(p).st_ino == inode
    assert case.files.verify(sha)
    with pytest.raises(ValueError):
        case.files.path_for("../../etc/passwd")
    assert case.evidence_path(sha) == p


def test_evidence_size_limit(case: Case) -> None:
    case.files.max_bytes = 10
    with pytest.raises(ValueError):
        case.files.put(b"x" * 11)


@pytest.mark.parametrize("name", ["", "A", "-x", ".hidden", "a/b", "..", "x" * 65, "a b", "ü"])
def test_invalid_case_names(name: str) -> None:
    with pytest.raises(InvalidCaseName):
        validate_name(name)


@pytest.mark.parametrize("name", ["a", "case-1", "op.x_2", "0" * 64])
def test_valid_case_names(name: str) -> None:
    assert validate_name(name) == name


def test_open_missing_and_duplicate(tmp_path: Path, cfg, case: Case) -> None:
    with pytest.raises(CaseNotFound):
        Case.open(tmp_path / "cases", "nope", config=cfg)
    with pytest.raises(FileExistsError):
        Case.create(tmp_path / "cases", "demo", config=cfg)


def test_settings_and_scope_validation(case: Case) -> None:
    assert case.settings["scope"] == ["example.com"]
    case.update_settings(scope="Example.org, 10.0.0.0/8 ,1.2.3.4", description="d", actor="gui")
    assert case.settings["scope"] == ["example.org", "10.0.0.0/8", "1.2.3.4"]
    with pytest.raises(ValueError):
        case.update_settings(scope=["not a scope!"])
    with pytest.raises(KeyError):
        case.update_settings(evil=1)
    with pytest.raises(TypeError):
        case.update_settings(allow_external_llm="yes")
    assert case.audit()[-1]["action"] == "case.update_settings"


def test_notes(case: Case) -> None:
    case.store.upsert_entity(Entity("domain", "example.com"))
    case.add_note("domain:example.com", "looks interesting", "cli")
    assert case.entity("domain:example.com")["notes"][0]["text"] == "looks interesting"
    with pytest.raises(LookupError):
        case.add_note("domain:nope.com", "x", "cli")


def test_approvals(case: Case) -> None:
    ap = case.create_approval(actor="mcp:claude", tool="run_active", args={"target": "example.com"},
                              reason="need scan")
    assert ap["status"] == "pending" and ap["id"].startswith("apr-")
    assert case.approvals("pending")[0]["id"] == ap["id"]
    with pytest.raises(PermissionError):
        case.resolve_approval(ap["id"], True, "mcp:claude")
    res = case.resolve_approval(ap["id"], True, "cli")
    assert res["status"] == "approved" and res["resolved_by"] == "cli"
    with pytest.raises(ValueError):
        case.resolve_approval(ap["id"], False, "gui")
    actions = [a["action"] for a in case.audit()]
    assert actions.count("approval.resolve") == 2 and "approval.create" in actions
    assert case.verify_audit()[0]


def test_stale_pending_approval_cannot_be_approved(case: Case, monkeypatch) -> None:
    """L-14: a request pending for more than 24 h is denied instead of approved."""
    from osint_os.core import store as store_mod
    ap = case.create_approval(actor="mcp:osint-ai", tool="run_active", args={"target": "example.com"})
    real = store_mod.time.time
    monkeypatch.setattr(store_mod.time, "time", lambda: real() + store_mod.PENDING_APPROVAL_TTL + 5)
    with pytest.raises(ValueError, match="expired"):
        case.resolve_approval(ap["id"], True, "gui")
    got = case.get_approval(ap["id"])
    assert got["status"] == "denied" and got["resolved_by"] == "system"
    assert case.verify_audit()[0]
    ap2 = case.create_approval(actor="mcp:osint-ai", tool="run_active", args={})
    monkeypatch.setattr(store_mod.time, "time", lambda: real() + 2 * store_mod.PENDING_APPROVAL_TTL + 10)
    assert case.resolve_approval(ap2["id"], False, "cli")["status"] == "denied"   # denying still works


def test_graph_without_reading_the_attributes(tmp_path, cfg) -> None:
    from osint_os.core.case import Case
    with Case.create(tmp_path / "cases", "g", config=cfg) as c:
        a, b = Entity("domain", "a.org"), Entity("person", 'Kim "role" Lee', attrs={"role": "x"})
        c.store.upsert_entity(a)
        c.store.upsert_entity(b)
        with_role = Relation(a.id, b.id, "registered_by", attrs={"role": "registrant" * 30})
        c.store.upsert_relation(with_role)
        c.store.upsert_relation(Relation(b.id, a.id, "mentions", attrs={"field": "role", "role": None}))
        plain, roles = c.graph(), c.graph(roles=True)
        assert plain["nodes"] == roles["nodes"] == [
            {"data": {"id": e["id"], "label": e["value"], "type": e["type"], "trust": e["trust"]}}
            for e in c.entities()]
        assert [e["data"]["kind"] for e in plain["edges"]] == [r["kind"] for r in c.relations()]
        assert not any("role" in e["data"] for e in plain["edges"])
        assert [e["data"].get("role") for e in roles["edges"] if e["data"]["id"] == with_role.id] == [
            ("registrant" * 30)[:200]]
        assert sum("role" in e["data"] for e in roles["edges"]) == 1


def test_what_shows_an_account_at_one_time_is_replaced() -> None:
    from osint_os.core.store import merge_attrs
    old = {"repos": [{"name": "a", "stars": 1}], "urls": ["x"]}
    assert merge_attrs(old, {"repos": [{"name": "a", "stars": 2}], "urls": ["y"]}) == {
        "repos": [{"name": "a", "stars": 2}], "urls": ["x", "y"]}


URLSCAN = {"via": "urlscan", "seen": "2026-12-06T14:21:00.000Z"}


@pytest.mark.parametrize("dns_first", [True, False])
def test_an_old_sighting_does_not_date_a_current_fact(case: Case, dns_first: bool) -> None:
    s = case.store
    a, b = Entity("domain", "example.com"), Entity("ip", "192.0.2.1")
    s.upsert_entity(a)
    s.upsert_entity(b)
    says = [("infra.dns", {"rdtype": "A"}), ("infra.urlscan", dict(URLSCAN)),
            ("infra.urlscan", {"via": "urlscan", "seen": "2024-01-01T00:00:00.000Z"}),
            ("infra.internetdb", {"via": "internetdb", "observed": True})]
    for source, attrs in says if dns_first else says[::-1]:
        s.upsert_relation(Relation(a.id, b.id, "resolves_to", source=source, attrs=attrs))
    [r] = s.relations()
    assert r["source"] == "infra.dns"
    assert r["attrs"] == {"rdtype": "A", "other_sightings": {
        "infra.urlscan": URLSCAN, "infra.internetdb": {"via": "internetdb", "observed": True}}}


def test_a_mixed_relation_of_an_older_version_is_put_right(case: Case) -> None:
    s = case.store
    a, b = Entity("domain", "example.com"), Entity("ip", "192.0.2.1")
    s.upsert_entity(a)
    s.upsert_entity(b)
    s.upsert_relation(Relation(a.id, b.id, "resolves_to", source="infra.dns",
                               attrs={"rdtype": "A", **URLSCAN, "other_sightings": {"x": "damaged"}}))
    d = s.upsert_relation(Relation(a.id, b.id, "resolves_to", source="infra.dns", attrs={"rdtype": "A"}))
    mixed = {"rdtype": "A", **URLSCAN}
    assert d["source"] == "infra.dns"
    assert d["attrs"] == {"rdtype": "A", "other_sightings": {"infra.urlscan": mixed}}
    # a newer scan takes that place, and the past of the same source is not kept
    newer = {"via": "urlscan", "seen": "2026-12-20T00:00:00.000Z"}
    for attrs in (newer, URLSCAN):
        d = s.upsert_relation(Relation(a.id, b.id, "resolves_to", source="infra.urlscan", attrs=dict(attrs)))
    assert d["attrs"] == {"rdtype": "A", "other_sightings": {"infra.urlscan": newer}}


def test_the_names_of_a_certificate_and_their_count_belong_together(case: Case) -> None:
    def seen(**attrs) -> dict:
        return case.store.upsert_entity(Entity("certificate", "crt.sh:1", attrs=attrs))["attrs"]
    seen(names=["a.example"])
    assert seen(names=["b.example"]) == {"names": ["a.example", "b.example"]}       # crt.sh: some of them
    whole = {"names": ["b.example", "c.example"], "san_dns_count": 2, "site_count": 2}
    assert seen(**whole) == whole
    assert seen(names=["b.example"], evidence="x") == {**whole, "evidence": "x"}


def test_links_between_profiles_are_still_put_together(case: Case) -> None:
    s = case.store
    a, b = Entity("url", "https://a.example/"), Entity("url", "https://b.example/")
    s.upsert_entity(a)
    s.upsert_entity(b)
    s.upsert_relation(Relation(a.id, b.id, "links_to", source="m1", attrs={"via": "link"}))
    d = s.upsert_relation(Relation(a.id, b.id, "links_to", source="m2", attrs={"certainty": "both_ways"}))
    assert d["source"] == "m1" and d["attrs"] == {"via": "link", "certainty": "both_ways"}


def test_every_site_that_claims_an_account_stays(case: Case) -> None:
    def claim(by: str) -> object:
        return case.store.upsert_entity(Entity("account", "https://social.example/shop",
                                               attrs={"claimed_by": by}))["attrs"]["claimed_by"]
    assert claim("https://real.example/") == "https://real.example/" == claim("https://real.example/")
    both = ["https://real.example/", "https://fake.example/"]
    assert claim("https://fake.example/") == both == claim("https://real.example/")
