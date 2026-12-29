# ruff: noqa: E501  (long literal protocol fixtures)
from __future__ import annotations

import json
from pathlib import Path

import pytest

from osint_os.ai import policy as pol
from osint_os.ai.policy import Policy, PolicyGateway, load_policy
from osint_os.ai.untrusted import PREAMBLE
from osint_os.core.entities import Entity

from .conftest import unwrap

OVERLAY_POLICY = (Path(__file__).resolve().parents[3] / "os/overlay/includes.chroot/etc/osint-os/policy.toml")


# ----------------------------------------------------------------------------- policy files
def test_shipped_policy_is_the_safest_default() -> None:
    assert load_policy(system=OVERLAY_POLICY, user=Path("/nonexistent")) == Policy()
    p = Policy()
    assert (p.level_max, p.allow_direct, p.allow_active) == ("passive", False, False)
    assert p.max_calls_per_minute == 60 and p.max_run_modules == 20


def test_user_policy_can_only_tighten(tmp_path: Path) -> None:
    sysf = tmp_path / "sys.toml"
    sysf.write_text('[gateway]\nlevel_max = "direct"\nallow_active = true\nmax_calls_per_minute = 50\n'
                    'tools = ["detect", "run_passive", "request_active"]\n')
    user = tmp_path / "user.toml"
    user.write_text('[gateway]\nlevel_max = "active"\nallow_direct = true\nallow_active = false\n'
                    'max_calls_per_minute = 500\nmax_run_modules = 5\napproval_ttl_seconds = 99999\n'
                    'tools = ["detect", "graph_query"]\nproviders = ["ollama", "bogus"]\n'
                    'direct_requires_scope = false\n')
    p = load_policy(system=sysf, user=user)
    assert p.level_max == "direct"            # user tried to raise -> ignored
    assert p.allow_direct is False            # system default false; user cannot enable
    assert p.allow_active is False            # user may disable
    assert p.max_calls_per_minute == 50       # user tried to raise -> min()
    assert p.max_run_modules == 5             # lowered
    assert p.approval_ttl_seconds == 900
    assert p.tools == ("detect",)             # intersection
    assert p.providers == ("ollama",)
    assert p.direct_requires_scope is True


def test_invalid_policy_values_fall_back(tmp_path: Path) -> None:
    sysf = tmp_path / "sys.toml"
    sysf.write_text('[gateway]\nlevel_max = "godmode"\nallow_active = "yes"\nmax_calls_per_minute = -1\n'
                    'unknown_key = 1\n')
    assert load_policy(system=sysf, user=tmp_path / "none") == Policy()
    sysf.write_text("not [ toml")
    assert load_policy(system=sysf, user=tmp_path / "none") == Policy()


# ----------------------------------------------------------------------------- gateway basics
async def test_cli_gui_and_bad_actors_rejected(make_gw) -> None:
    gw = make_gw()
    for actor in ("cli", "gui", "system", "mcp:", "mcp:Bad Name", "root", "ai:x;rm"):
        res = await gw.call(actor, "detect", {"text": "example.com"})
        assert res["ok"] is False and "invalid actor" in unwrap(res["error"])


async def test_allowlist_and_validation(make_gw) -> None:
    gw = make_gw(tools=("detect",))
    assert (await gw.call("mcp:claude", "detect", {"text": "example.com"}))["ok"] is True
    res = await gw.call("mcp:claude", "list_modules", {})
    assert not res["ok"] and "not allowed" in unwrap(res["error"])
    res = await gw.call("mcp:claude", "approve", {})
    assert not res["ok"]
    res = await gw.call("mcp:claude", "detect", {"text": "x", "shell": "id"})
    assert not res["ok"] and "unexpected argument" in unwrap(res["error"])
    gw = make_gw()
    res = await gw.call("mcp:claude", "graph_query", {"case": "../etc"})
    assert not res["ok"] and "invalid format" in unwrap(res["error"])


async def test_rate_limit(make_gw) -> None:
    gw = make_gw(max_calls_per_minute=3)
    oks = [(await gw.call("mcp:claude", "detect", {"text": "example.com"}))["ok"] for _ in range(4)]
    assert oks == [True, True, True, False]
    assert (await gw.call("mcp:codex", "detect", {"text": "example.com"}))["ok"] is True  # per actor


async def test_external_llm_flag_blocks_case_access(make_gw, make_case, opener) -> None:
    make_case("secret", allow_external_llm=False)
    gw = make_gw()
    for actor in ("mcp:claude", "ai:anthropic", "ai:openai", "ai:xai"):
        res = await gw.call(actor, "graph_query", {"case": "secret"})
        assert not res["ok"] and "allow_external_llm" in unwrap(res["error"])
    assert (await gw.call("ai:ollama", "graph_query", {"case": "secret"}))["ok"] is True
    with opener("secret") as c:
        rows = [r for r in c.audit() if r["action"] == "ai.tool"]
        assert any(r["result"].startswith("denied") and r["actor"] == "mcp:claude" for r in rows)
        assert c.verify_audit()[0]


async def test_outside_ai_cannot_ask_whether_a_case_exists(make_gw, make_case) -> None:
    make_case("secret", allow_external_llm=False)
    gw = make_gw()
    said = [unwrap((await gw.call("mcp:claude", "graph_query", {"case": name}))["error"]) for name in ("secret", "nosuch")]
    assert said[0].replace("secret", "nosuch") == said[1]
    assert "no case named" in unwrap((await gw.call("ai:ollama", "graph_query", {"case": "nosuch"}))["error"])


async def test_case_list_and_create(make_gw, make_case, opener) -> None:
    make_case("open1")
    make_case("closed1", allow_external_llm=False)
    gw = make_gw()
    names = [x["name"] for x in unwrap((await gw.call("mcp:claude", "case_list", {}))["data"])]
    assert names == ["open1"]
    names = [x["name"] for x in unwrap((await gw.call("ai:ollama", "case_list", {}))["data"])]
    assert sorted(names) == ["closed1", "open1"]
    res = await gw.call("mcp:claude", "case_create", {"name": "newcase", "description": "x"})
    assert res["ok"]
    with opener("newcase") as c:
        assert c.settings["scope"] == [] and c.settings["allow_external_llm"] is True
    res = await gw.call("mcp:claude", "case_create", {"name": "newcase"})
    assert not res["ok"]


# ----------------------------------------------------------------------------- runs / levels
async def test_run_passive_wraps_and_never_chains(make_gw, make_case, opener) -> None:
    make_case("c1")
    gw = make_gw()
    res = await gw.call("mcp:claude", "run_passive", {"case": "c1", "input": "example.com"})
    assert res["ok"] and res["preamble"] == PREAMBLE
    data = res["data"]
    assert len({e["id"] for e in data["entities"]}) == len(data["entities"]) > 0
    assert unwrap(data["status"]) == "ok"
    with opener("c1") as c:
        assert c.approvals() == []                                # injected "request_active" = data only
        assert {e["trust"] for e in c.entities() if e["type"] == "keyword"} == {"untrusted"}
        runs = c.store.runs()
        assert runs[0]["actor"] == "mcp:claude" and runs[0]["level_max"] == "passive"


async def test_level_ceiling(make_gw, make_case, opener) -> None:
    make_case("c1", scope=["example.com"])
    res = await make_gw().call("mcp:claude", "run_passive", {"case": "c1", "input": "example.com",
                                                             "level": "direct"})
    assert not res["ok"] and res["code"] == "ai_web_off"
    res = await make_gw(allow_direct=True).call("mcp:claude", "run_passive", {
        "case": "c1", "input": "example.com", "level": "direct"})
    assert not res["ok"] and "ceiling" in unwrap(res["error"]) and "code" not in res
    res = await make_gw(level_max="direct").call("mcp:claude", "run_passive",
                                                 {"case": "c1", "input": "example.com", "level": "direct"})
    assert res["ok"]
    assert "direct ran" in json.dumps(unwrap(res["data"]))
    # out of scope direct is refused even when the ceiling allows direct
    res = await make_gw(level_max="direct").call("mcp:claude", "run_passive",
                                                 {"case": "c1", "input": "other.org", "level": "direct"})
    assert not res["ok"] and "outside the case scope" in unwrap(res["error"])


async def test_max_run_modules(make_gw, make_case) -> None:
    make_case("c1")
    res = await make_gw(max_run_modules=0).call("mcp:claude", "run_passive", {"case": "c1", "input": "example.com"})
    assert not res["ok"] and "at most 0" in unwrap(res["error"])


# ----------------------------------------------------------------------------- approvals
async def _request(gw, **kw):
    args = {"case": "c1", "action": "run", "target": "example.com", "level": "active",
            "reason": "port check", **kw}
    return await gw.call("mcp:claude", "request_active", args)


async def test_request_active_gates(make_gw, make_case) -> None:
    make_case("c1")
    res = await _request(make_gw())
    assert not res["ok"] and "does not allow" in unwrap(res["error"])       # allow_active false
    res = await _request(make_gw(allow_active=True))
    assert not res["ok"] and "requires a case scope" in unwrap(res["error"])
    make_case("c2", scope=["example.com"])
    res = await _request(make_gw(allow_active=True), case="c2", target="evil.example")
    assert not res["ok"] and "outside the case scope" in unwrap(res["error"])


async def test_approval_lifecycle(make_gw, make_case, opener) -> None:
    make_case("c1", scope=["example.com"])
    now = [1_000_000.0]
    gw = make_gw(clock=lambda: now[0], allow_active=True)
    res = await _request(gw)
    assert res["ok"]
    aid = unwrap(res["data"])["approval"]["id"]
    with opener("c1") as c:
        assert c.get_approval(aid)["status"] == "pending"
        assert c.approvals("pending")[0]["actor"] == "mcp:claude"
    run = {"case": "c1", "approval_id": aid}
    res = await gw.call("mcp:claude", "run_approved", run)                 # still pending
    assert not res["ok"] and "pending" in unwrap(res["error"])
    with opener("c1") as c:
        with pytest.raises(PermissionError):                               # AI actors cannot approve
            c.resolve_approval(aid, True, "mcp:claude")
        ap = c.resolve_approval(aid, True, "gui")
    now[0] = ap["resolved_at"] + 10
    res = await gw.call("mcp:codex", "run_approved", run)                  # other requester
    assert not res["ok"] and "different requester" in unwrap(res["error"])
    res = await gw.call("mcp:claude", "run_approved", run)
    assert res["ok"], res
    assert "active ran" in json.dumps(unwrap(res["data"]))
    res = await gw.call("mcp:claude", "run_approved", run)                 # single use
    assert not res["ok"] and "already used" in unwrap(res["error"])
    with opener("c1") as c:
        assert c.verify_audit()[0]
        actions = [r["action"] for r in c.audit()]
        assert actions.count("approval.consume") == 1


async def test_approval_expiry_and_scope_recheck(make_gw, make_case, opener) -> None:
    make_case("c1", scope=["example.com"])
    now = [1_000_000.0]
    gw = make_gw(clock=lambda: now[0], allow_active=True)
    ids = [unwrap((await _request(gw))["data"])["approval"]["id"] for _ in range(2)]
    with opener("c1") as c:
        for aid in ids:
            resolved = c.resolve_approval(aid, True, "cli")["resolved_at"]
    now[0] = resolved + 901
    res = await gw.call("mcp:claude", "run_approved", {"case": "c1", "approval_id": ids[0]})
    assert not res["ok"] and "expired" in unwrap(res["error"])
    now[0] = resolved + 5
    with opener("c1") as c:
        c.update_settings(scope=["other.org"], actor="cli")                # investigator narrows scope
    res = await gw.call("mcp:claude", "run_approved", {"case": "c1", "approval_id": ids[1]})
    assert not res["ok"] and "outside the case scope" in unwrap(res["error"])
    # policy tightened after approval -> refused too
    with opener("c1") as c:
        c.update_settings(scope=["example.com"], actor="cli")
    gw2 = make_gw(clock=lambda: now[0], allow_active=False)
    res = await gw2.call("mcp:claude", "run_approved", {"case": "c1", "approval_id": ids[1]})
    assert not res["ok"] and "no longer allows" in unwrap(res["error"])


async def test_denied_approval_and_pending_cap(make_gw, make_case, opener) -> None:
    make_case("c1", scope=["example.com"])
    gw = make_gw(allow_active=True, max_pending_approvals=2)
    a = [await _request(gw) for _ in range(3)]
    assert [x["ok"] for x in a] == [True, True, False]
    aid = unwrap(a[0]["data"])["approval"]["id"]
    with opener("c1") as c:
        c.resolve_approval(aid, False, "cli")
    res = await gw.call("mcp:claude", "run_approved", {"case": "c1", "approval_id": aid})
    assert not res["ok"] and "denied" in unwrap(res["error"])


def test_is_external() -> None:
    assert pol.is_external("mcp:claude") and pol.is_external("ai:anthropic") and pol.is_external("ai:xai")
    assert not pol.is_external("ai:ollama")
    assert pol.is_external("mcp:ollama")       # MCP clients are always treated as external


async def test_a_mistake_of_ours_is_an_answer_and_logged_without_its_words(make_gw, make_case, opener, monkeypatch) -> None:
    make_case("c1")
    gw = make_gw()

    async def broken(*_a):
        return {}["900101 secret"].x
    monkeypatch.setattr(PolicyGateway, "_t_graph_query", broken)            # LookupError: known, said

    async def worse(*_a):
        raise AttributeError("'list' object has no attribute 'secret'")
    monkeypatch.setattr(PolicyGateway, "_t_leads", worse)
    assert not (await gw.call("mcp:claude", "graph_query", {"case": "c1"}))["ok"]
    res = await gw.call("mcp:claude", "leads", {"case": "c1"})
    assert not res["ok"] and "unexpected error" in res["error"] and "secret" not in json.dumps(res)
    row = json.loads(gw.log.path.read_text().splitlines()[-1])
    assert row["tool"] == "leads" and row["result"] == "error: AttributeError"
    with opener("c1") as c:
        assert c.audit()[-1]["result"] == "error: AttributeError"


async def test_gateway_log_written(make_gw, tmp_path: Path) -> None:
    gw = make_gw()
    await gw.call("mcp:claude", "detect", {"text": "example.com"})
    await gw.call("cli", "detect", {"text": "example.com"})
    lines = [json.loads(x) for x in (tmp_path / "gw.jsonl").read_text().splitlines()]
    assert [x["result"] for x in lines] == ["ok", "denied: invalid actor"]
    assert oct((tmp_path / "gw.jsonl").stat().st_mode & 0o777) == "0o600"


# ------------------------------------------------------------------ identity numbers (review M2, M3)
RRN = "900101-1234567"


async def test_identity_numbers_reach_neither_log_nor_model(make_gw, make_case, opener, tmp_path) -> None:
    make_case("c1")
    gw = make_gw()
    calls = [("run_passive", {"case": "c1", "input": RRN}), ("graph_query", {"case": "c1", "q": f"x {RRN}"}),
             ("run_passive", {"case": "c1", "input": "example.com", "modules": [RRN]}),
             ("entity_get", {"case": "c1", "entity_id": f"file:{RRN}.txt"}),
             ("request_active", {"case": "c1", "action": "run", "target": RRN, "level": "passive",
                                 "reason": f"because {RRN}"}),
             ("case_create", {"name": RRN}), ("case_create", {"name": "c2", "description": f"Kim {RRN}"}),
             ("entity_get", {"case": RRN, "entity_id": "ip:192.0.2.1"}), (RRN, {})]
    for tool, args in calls:
        res = await gw.call("mcp:osint-ai", tool, args)
        assert RRN not in str(res), tool
    logged = (tmp_path / "gw.jsonl").read_text()
    assert RRN not in logged and "[redacted: kr_rrn]" in logged and len(logged.splitlines()) == len(calls)
    with opener("c1") as c:
        assert RRN not in str(c.audit()) and "[redacted: kr_rrn]" in str(c.audit())
        # stored by an older version, or typed by the investigator as a keyword
        c.store.upsert_entity(Entity("file", "d.txt", attrs={"fields": {"주민등록번호": RRN}, "text": f"a {RRN}",
                                                             "card": "4111 1111 1111 1111"}))
    for tool, args in (("entity_get", {"entity_id": "file:d.txt"}), ("graph_query", {})):
        text = str(await gw.call("mcp:osint-ai", tool, {"case": "c1", **args}))
        assert "900101-*******" in text and RRN not in text and "4111 1111" not in text
