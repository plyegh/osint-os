"""C5: key findings as a read-only AI tool."""
from __future__ import annotations

import json
import sys
import types

from .conftest import INJECTION, unwrap


def _row(i: int, **kw):
    return {"id": f"f{i}", "severity": "check", "kind": "hidden_text",
            "params": {"text": INJECTION, INJECTION: 1},
            "entity_id": "file:letter.txt", "module": "media.document_text", "evidence": ["ab" * 32],
            "status": "open", "private": "not in the contract", **kw}


async def test_findings_wrapped_limited_read_only(make_gw, make_case, opener, monkeypatch) -> None:
    rows = [_row(1), _row(2, status="rejected"), _row(3, severity="info")]
    stub = types.ModuleType("osint_os.core.findings")
    stub.findings = lambda case: rows
    monkeypatch.setitem(sys.modules, "osint_os.core.findings", stub)
    make_case("c1")
    gw = make_gw()
    res = await gw.call("mcp:local", "findings", {"case": "c1", "limit": 1})
    assert res["ok"] and res["data"]["total"] == 3 and len(res["data"]["findings"]) == 1
    first = res["data"]["findings"][0]
    assert set(first) == {"id", "severity", "kind", "params", "entity_id", "module", "evidence", "status"}
    assert set(first["params"]["text"]) == {"untrusted"}
    assert set(first["params"]["_pairs"][0]["key"]) == {"untrusted"}      # hostile keys are wrapped too
    assert "\x1b" not in json.dumps(res) and "\\u202e" not in json.dumps(res)
    res = await gw.call("mcp:local", "findings", {"case": "c1", "severity": "check", "status": "open"})
    assert [f["id"] for f in unwrap(res["data"])["findings"]] == ["f1"]
    assert not (await gw.call("mcp:local", "findings", {"case": "c1", "status": "x"}))["ok"]
    make_case("closed", allow_external_llm=False)
    assert not (await gw.call("mcp:local", "findings", {"case": "closed"}))["ok"]
    # no tool writes a finding's status
    res = await gw.call("mcp:local", "findings", {"case": "c1", "id": "f1", "status": "confirmed"})
    assert not res["ok"]
