from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

import pytest

from osint_os.core.audit import GENESIS, canonical_json
from osint_os.core.case import Case


@pytest.fixture
def case(tmp_path: Path, cfg) -> Case:
    c = Case.create(tmp_path / "cases", "audit", config=cfg)
    for i in range(5):
        c.audit_event("cli", "test.event", {"i": i, "text": "ünïcode"})
    yield c
    c.close()


def _raw(case: Case) -> sqlite3.Connection:
    conn = sqlite3.connect(case.path / "case.db", isolation_level=None)
    conn.execute("DROP TRIGGER audit_no_update")
    conn.execute("DROP TRIGGER audit_no_delete")
    return conn


def test_chain_formula(case: Case) -> None:
    rows = case.audit()
    assert rows[0]["prev_hash"] == GENESIS
    for prev, row in zip(rows, rows[1:], strict=False):
        assert row["prev_hash"] == prev["hash"]
    r = rows[2]
    body = {"seq": r["seq"], "ts": r["ts"], "actor": r["actor"], "action": r["action"],
            "params_json": canonical_json(r["params"]), "result": r["result"], "prev_hash": r["prev_hash"]}
    expect = hashlib.sha256((r["prev_hash"] + json_canon(body)).encode()).hexdigest()
    assert r["hash"] == expect
    assert case.verify_audit() == (True, "audit chain intact (6 entries)")


def json_canon(o: dict) -> str:
    import json
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def test_triggers_block_modification(case: Case) -> None:
    conn = sqlite3.connect(case.path / "case.db")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE audit SET actor = 'x' WHERE seq = 1")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("DELETE FROM audit WHERE seq = 1")
    conn.close()


def test_tamper_modified_row(case: Case) -> None:
    conn = _raw(case)
    conn.execute("UPDATE audit SET params_json = '{\"i\":99}' WHERE seq = 3")
    ok, msg = case.verify_audit()
    assert not ok and "row 3" in msg and "hash mismatch" in msg


def test_tamper_rehashed_row_breaks_link(case: Case) -> None:
    conn = _raw(case)
    conn.execute("UPDATE audit SET hash = ? WHERE seq = 3", ("f" * 64,))
    ok, msg = case.verify_audit()
    assert not ok


def test_tamper_deleted_row(case: Case) -> None:
    conn = _raw(case)
    conn.execute("DELETE FROM audit WHERE seq = 2")
    ok, msg = case.verify_audit()
    assert not ok and "gap" in msg


def test_append_after_reopen_continues_chain(tmp_path: Path, cfg, case: Case) -> None:
    case.close()
    with Case.open(tmp_path / "cases", "audit", config=cfg) as c:
        c.audit_event("gui", "x", {})
        assert c.verify_audit()[0]
        assert c.audit()[-1]["seq"] == 7
