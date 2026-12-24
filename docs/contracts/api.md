# Python API (`osint_os.api`) — used by CLI, Studio backend and the AI gateway

Implemented by ⑤ in `tools/osint_os/api.py` on top of `osint_os.core`. Nothing outside
`osint_os.core`/`osint_os.api` may touch the case database directly.

```python
from osint_os import api

api.detect(text: str) -> list[dict]            # [{"type": "domain", "value": "example.com"}], best first
api.list_modules() -> list[dict]               # Module.info() + {"available": bool, "missing": [...], "reason": str}  # reason "" or e.g. "not installed: missing binary maigret"
api.suggest(text_or_type: str, *, limit: int = 15, category: str | None = None) -> list[dict]
        # catalog items (catalog.md) ranked for the detected input type; includes alive/flags
api.list_cases() -> list[dict]                 # [{"name","path","created","entities","description"}]
api.create_case(name: str, *, description: str = "", scope: list[str] | None = None,
                allow_external_llm: bool = False) -> "Case"
api.open_case(name: str) -> "Case"             # raises CaseNotFound
api.cases_root() -> pathlib.Path               # $OSINT_CASES_DIR or ~/cases

class Case:
    name: str; path: pathlib.Path
    settings: dict                              # {"description","scope","allow_external_llm","created"}
    def update_settings(self, **kw) -> None     # audited
    def entities(self, *, type: str | None = None, q: str | None = None, limit: int = 1000) -> list[dict]
    def entity(self, entity_id: str) -> dict | None   # + "relations": [...], "evidence": [...]
    def relations(self) -> list[dict]
    def graph(self) -> dict                    # {"nodes":[{"data":{...}}], "edges":[{"data":{...}}]} (Cytoscape JSON)
    def evidence(self) -> list[dict]
    def evidence_path(self, sha256: str) -> pathlib.Path
    def timeline(self) -> list[dict]           # runs + module events + evidence, sorted by ts
    def audit(self, *, limit: int = 500) -> list[dict]
    def verify_audit(self) -> tuple[bool, str] # hash chain check
    def add_note(self, entity_id: str, text: str, actor: str) -> None
    async def run(self, text: str, *, modules: list[str] | None = None, level_max: str = "passive",
                  actor: str = "cli", run_id: str | None = None,
                  allow_local_files: bool = False) -> AsyncIterator[RunEvent]
    async def pivot(self, entity_id: str, *, modules: list[str] | None = None,
                    level_max: str = "passive", actor: str = "cli",
                    allow_local_files: bool = False) -> AsyncIterator[RunEvent]
    # allow_local_files=True only for the human front ends (CLI, Studio): a path-like input
    # (/ ./ ../ ~/ file:) becomes a file entity. Every other caller (AI gateway) gets
    # LocalFileDenied for path-like input, whether or not the file exists.
    def report(self, fmt: str = "html", *, out: pathlib.Path | None = None) -> pathlib.Path  # md|html|json
    def export(self, out: pathlib.Path) -> pathlib.Path   # tar.zst of the case dir + manifest of hashes
    def audit_event(self, actor: str, action: str, params: dict, result: str = "ok") -> None
    # approvals (used by the AI gateway ⑪, Studio ⑫ and `osint approvals`)
    def create_approval(self, *, actor: str, tool: str, args: dict, reason: str = "") -> dict
        # -> {"id","status":"pending","actor","tool","args","reason","created","resolved_by","resolved_at"}
    def approvals(self, status: str | None = None) -> list[dict]
    def get_approval(self, approval_id: str) -> dict | None
    def resolve_approval(self, approval_id: str, approve: bool, actor: str) -> dict   # audited; only "cli"/"gui" actors may resolve
        # a request pending for more than 24 h cannot be approved: it is denied (resolved_by
        # "system") and ValueError is raised, so stale requests are never approved out of context
```

* `actor` strings: `cli`, `gui`, `mcp:<client>`, `ai:<provider>`, `system`.
* `level_max="active"` raises `PermissionError` unless the case has a non-empty `scope` and
  the caller passed it explicitly; the AI gateway never passes it without a human approval.
* Case layout: `<cases_root>/<name>/case.db` (SQLite WAL), `evidence/<aa>/<sha256>`,
  `reports/`, `exports/`, `files/` (added through Studio). Dirs 0700, files 0600. Names match `^[a-z0-9][a-z0-9._-]{0,63}$`.
* Audit log: table `audit(seq, ts, actor, action, params_json, result, prev_hash, hash)` with
  `hash = sha256(prev_hash || canonical_json(row_without_hash))` — tamper-evident.

## 0.4.0
`create_case(name=None, title=...)`, `list_cases(include_damaged=True)`, `Case.run/pivot(type=, options=)`, `Case.report(lang=)`,
`Case.findings()`, `Case.set_finding_status(id, status, actor)`. New errors: `CaseDamaged`, `SensitiveInput`.

## 0.5.0: sanctions lists
Entity attribute `sanctions_check = {candidates, refs: ["<list> <ref>"], lists: [{list, list_date, published, entries, age_days,
outdated, hits}], not_checked: [{list, reason: missing|damaged|unsupported}], left_out}`. `list_date` is the day of the download,
`published` the publisher's own date ("" when unknown); `age_days < 0` means a download date in the future (outdated).
"No candidate" may only be said when `lists` is not empty, `candidates == 0` and `left_out == 0`.
Findings: `list_missing` {input, lists[], reason}; `list_left_out` {input, count, candidates}; `sanctions_candidate` disappears when its list was checked again without it,
unless it has a verdict.

## 0.6.0 additions (docs/releases/0.6.0.md, E1..E4)
```python
case.watches() -> list[dict]        # {id, entity_id, modules, every, created, last_run, last_run_id, unseen, not_checked, waiting}
    # waiting: ids (100 at most) that were missing for the first time in the last check: gone if the next one does not show them either
case.add_watch(entity_id, *, modules=None, every="manual", actor) -> dict   # ValueError, LookupError, PermissionError
case.remove_watch(watch_id, *, actor) -> bool
case.run_watch(watch_id, *, actor, run_id=None) -> AsyncIterator[RunEvent]  # passive; ends with "finished" whose data has "changes": int
case.changes(*, since=0.0, watch_id=None, limit=500) -> list[dict]
    # {id, watch_id, entity_id, run_id, ts, module, kind: added|removed|changed, subject, attr, old, new}; newest first
case.export_data(fmt, out: Path) -> Path      # csv | graphml | stix | geojson; case.export(out) stays the archive
osint_os.api.import_case(path, *, name=None, actor) -> Case                  # core.importer.ImportRefused(ValueError) with .code
osint_os.core.watch.auto_status() -> {"enabled": bool, "available": bool}; auto_set(enabled: bool)
```

After the first review of 0.6.0:
```python
case.watch_sources(entity_id) -> list[dict]  # {module, resolves_target, chosen: bool, part: bool, why: "" | not_connected | gave_nothing | not_checked | cannot_change | above_level | not_installed}
    # part: its newest answer was not complete
    # over all runs of the entity, not only the last one; "chosen" is the default selection of add_watch
case.gone() -> dict[str, dict]     # entity id or relation id -> {since, module, watch_id}: a watch saw it leave and no source has shown it since
    # an entity is there only when none of its relations is still current; typing it in again does not count as shown
case.settings["imported"]          # None | {at, sha256, missing_evidence}
change["role"], ["role_detail"]                     # str: kind of the relation that tied the subject to the watched entity ("" if none)
Module.info()["resolves_target"]   # bool
case.watch_checks() -> dict[str, dict]   # run id -> {changes, first, missed, waiting}
```
