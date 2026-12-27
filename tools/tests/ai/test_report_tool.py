"""The report an AI asks for: never the draft of the investigator, always with everything hidden."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from osint_os.ai.policy import Policy, PolicyGateway
from osint_os.core.case import Case
from osint_os.core.entities import Entity

from .conftest import unwrap


@pytest.mark.parametrize("fmt", ["md", "html", "json"])
async def test_no_draft_and_hidden(tmp_path: Path, fmt: str) -> None:
    with Case.create(tmp_path / "cases", "c1", title="Case of John Doe",
                     allow_external_llm=True) as case:
        for type_, value in (("person", "John Doe"), ("phone", "+821012345678"),
                             ("email", "john@example.com")):
            case.store.upsert_entity(Entity(type_, value))
        case.add_note("person:John Doe", "called john@example.com, 010-1234-5678", "cli")
        case.save_report_draft({"title": "My title", "author": "Me Myself", "summary": "not finished",
                                "mask": []})
    res = await PolicyGateway(Policy(), case_opener=lambda _n: Case.open(tmp_path / "cases", "c1")).call(
        "mcp:local", "report", {"case": "c1", "format": fmt})
    assert res["ok"], res
    data = unwrap(res["data"])
    assert "path" not in data and str(tmp_path) not in json.dumps(res)
    assert data["hidden"] == ["phones", "emails", "names"] and "John" not in json.dumps(res)
    text = (tmp_path / "cases" / "c1" / "reports" / data["file"]).read_text()
    for secret in ("John Doe", "john@", "1234-5678", "1012345678", "My title", "Me Myself", "not finished"):
        assert secret not in text, secret
    with Case.open(tmp_path / "cases", "c1") as case:
        assert case.report_draft()["summary"] == "not finished"        # the draft itself is as it was
