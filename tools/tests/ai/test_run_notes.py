"""What a run could not check must reach the model, not only the investigator."""
from __future__ import annotations

from osint_os.core.entities import LogEvent

from .conftest import PassiveDummy, unwrap


async def test_warnings_and_coded_notes_are_in_the_summary(make_gw, make_case, monkeypatch) -> None:
    async def run(self, ctx, entity):
        yield LogEvent("warning", "not checked, no copy: UN " + "x" * 900, "list_missing")
        yield LogEvent("info", "nothing known", "no_result")
        yield LogEvent("info", "chatter")
        for i in range(100):
            yield LogEvent("warning", f"w{i}")
    monkeypatch.setattr(PassiveDummy, "run", run)
    make_case("c1")
    res = await make_gw().call("mcp:local", "run_passive", {
        "case": "c1", "input": "example.com", "modules": ["test.passive"]})
    assert res["ok"], res
    notes = unwrap(res["data"])["notes"]
    assert notes[0]["module"] == "test.passive" and notes[0]["code"] == "list_missing"
    assert notes[0]["message"].startswith("not checked, no copy: UN") and len(notes[0]["message"]) <= 300
    assert notes[1]["code"] == "no_result" and len(notes) <= 30
    assert not any(n["message"] == "chatter" for n in notes)
    assert unwrap(res["data"])["notes_left_out"] == 102 - len(notes)
