"""C5: key findings as a read-only AI tool."""
from __future__ import annotations

import json

from .conftest import INJECTION, unwrap


def _row(i: int, **kw):
    return {"id": f"f{i}", "severity": "check", "kind": "hidden_text",
            "params": {"text": INJECTION, INJECTION: 1},
            "entity_id": "file:letter.txt", "module": "media.document_text", "evidence": ["ab" * 32],
            "status": "open", "private": "not in the contract", **kw}


async def test_findings_wrapped_limited_read_only(make_gw, make_case, opener, monkeypatch) -> None:
    rows = [_row(1), _row(2, status="rejected"), _row(3, severity="info")]
    monkeypatch.setattr("osint_os.core.findings.findings", lambda case: rows)
    make_case("c1")
    gw = make_gw()
    res = await gw.call("mcp:local", "findings", {"case": "c1", "limit": 1})
    assert res["ok"] and res["data"]["total"] == 3 and len(res["data"]["findings"]) == 1
    first = res["data"]["findings"][0]
    assert set(first) == {"id", "severity", "kind", "params", "entity_id", "module", "evidence", "status"}
    assert isinstance(first["params"]["text"], str)
    assert isinstance(first["params"]["_pairs"][0]["key"], str)           # a hostile key is no field name
    assert "\x1b" not in json.dumps(res) and "\\u202e" not in json.dumps(res)
    res = await gw.call("mcp:local", "findings", {"case": "c1", "severity": "check", "status": "open"})
    assert [f["id"] for f in unwrap(res["data"])["findings"]] == ["f1"]
    assert not (await gw.call("mcp:local", "findings", {"case": "c1", "status": "x"}))["ok"]
    make_case("closed", allow_external_llm=False)
    assert not (await gw.call("mcp:local", "findings", {"case": "closed"}))["ok"]
    # no tool writes a finding's status
    res = await gw.call("mcp:local", "findings", {"case": "c1", "id": "f1", "status": "confirmed"})
    assert not res["ok"]


async def test_failed_modules_are_one_line_each_behind_the_findings(make_gw, make_case, monkeypatch) -> None:
    def failed(i: int, module: str, about: str, message: str = "no answer", **kw):
        return _row(i, kind="module_failed", module=module,
                    params={"module": module, "message": message, "input": about}, **kw)
    rows = [*(failed(i, "infra.a", f"{i}.example") for i in range(7)), failed(7, "infra.b", "x", "broken"),
            failed(8, "infra.b", "x", status="rejected"), _row(9)]
    monkeypatch.setattr("osint_os.core.findings.findings", lambda case: rows)
    make_case("c1")
    gw = make_gw()
    d = (await gw.call("mcp:local", "findings", {"case": "c1", "limit": 1}))["data"]
    assert d["total"] == 1 and [f["id"] for f in d["findings"]] == ["f9"]
    a, b, no = d["failed_modules"]
    assert a == {"module": "infra.a", "status": "open", "times": 7, "messages": ["no answer"],
                 "inputs": [f"{i}.example" for i in range(5)]}
    assert b["messages"] == ["broken"] and no["status"] == "rejected"
    d = (await gw.call("mcp:local", "findings", {"case": "c1", "status": "rejected"}))["data"]
    assert d["findings"] == [] and [x["module"] for x in d["failed_modules"]] == ["infra.b"]
    d = (await gw.call("mcp:local", "findings", {"case": "c1", "severity": "info"}))["data"]
    assert d == {"total": 0, "findings": []}
