"""Hash-chained, tamper-evident audit log.

``hash = sha256(prev_hash || canonical_json(row_without_hash))`` where ``row_without_hash`` is
``{seq, ts, actor, action, params_json, result, prev_hash}`` and canonical JSON uses
``sort_keys=True, separators=(",", ":"), ensure_ascii=False``. The first row's prev_hash is
64 zeros.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from typing import Any

GENESIS = "0" * 64
FIELDS = ("seq", "ts", "actor", "action", "params_json", "result", "prev_hash")
MAX_PARAMS_JSON = 64_000


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def row_hash(row: dict[str, Any]) -> str:
    body = {k: row[k] for k in FIELDS}
    return hashlib.sha256((row["prev_hash"] + canonical_json(body)).encode("utf-8")).hexdigest()


def append(conn: sqlite3.Connection, actor: str, action: str, params: dict[str, Any],
           result: str = "ok") -> dict[str, Any]:
    """Append one row. Must be called inside a write transaction (BEGIN IMMEDIATE) so that
    concurrent writers (CLI + Studio) cannot fork the chain."""
    params_json = canonical_json(params)
    if len(params_json) > MAX_PARAMS_JSON:
        params_json = canonical_json({"truncated": True, "preview": params_json[:4000]})
    last = conn.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    seq, prev = (last[0] + 1, last[1]) if last else (1, GENESIS)
    row: dict[str, Any] = {"seq": seq, "ts": time.time(), "actor": str(actor)[:200],
                           "action": str(action)[:200], "params_json": params_json,
                           "result": str(result)[:2000], "prev_hash": prev}
    row["hash"] = row_hash(row)
    conn.execute(
        "INSERT INTO audit(seq, ts, actor, action, params_json, result, prev_hash, hash) "
        "VALUES (:seq, :ts, :actor, :action, :params_json, :result, :prev_hash, :hash)", row)
    return row


def verify(conn: sqlite3.Connection) -> tuple[bool, str]:
    prev, expected_seq, n = GENESIS, 1, 0
    cur = conn.execute("SELECT seq, ts, actor, action, params_json, result, prev_hash, hash "
                       "FROM audit ORDER BY seq")
    for r in cur:
        row = dict(zip((*FIELDS, "hash"), r, strict=True))
        if row["seq"] != expected_seq:
            return False, f"gap in audit chain: expected seq {expected_seq}, found {row['seq']}"
        if row["prev_hash"] != prev:
            return False, f"audit row {row['seq']}: prev_hash does not match previous row"
        if row_hash(row) != row["hash"]:
            return False, f"audit row {row['seq']}: hash mismatch (row modified)"
        prev, expected_seq, n = row["hash"], expected_seq + 1, n + 1
    return True, f"audit chain intact ({n} entries)"
