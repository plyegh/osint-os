# Python API (`osint_os.api`) — used by CLI, Studio backend and the AI gateway

Implemented by ⑤ in `tools/osint_os/api.py` on top of `osint_os.core`. Nothing outside
`osint_os.core`/`osint_os.api` may touch the case database directly.

```python
from osint_os import api

api.detect(text: str) -> list[dict]            # [{"type": "domain", "value": "example.com"}], best first; geo: + "near" (entities.md)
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
    def entity(self, entity_id: str) -> dict | None   # + "relations": [...], "evidence": [...]; geo: + "near" (entities.md)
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
    def report(self, fmt: str = "html", *, out: pathlib.Path | None = None, lang: str = "en",
               options: dict | None = None) -> pathlib.Path  # md|html|json; options: see 0.7.0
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

## 0.7.0: report (docs/releases/0.7.0.md, G3)
```python
case.report(fmt, *, out=None, lang="en", options=None) -> Path
case.report_draft() -> dict                 # always all six keys
case.save_report_draft(options) -> None
# options: {title: str, author: str, summary: str, sections: [...], appendix: [...], mask: [...]}
#   sections: summary findings unchecked notes changes evidence method (default: all); appendix: values log; mask: phones emails names
#   title, author: one line, 120 characters at most; summary: 100,000. Anything unknown or of a wrong type: ValueError
```
* **A key that is left out has the value of the draft**, in `report` and in `save_report_draft`. A caller that does not know `mask`
  (an older script) therefore never writes in full what the investigator wanted hidden. The AI gateway does not use the draft
  (ai-gateway.md). `mask: []` turns it off. An empty title means the case title.
* The draft is one row of the case settings (`report`). It is not in `case.settings`, not in the audit log, and an import does not take it over
  (nor `guides`). `report.generate` in the audit log has format, path, language, sections, appendix, mask and the SHA-256 of the file.
* JSON is complete whatever `sections` and `appendix` say. New keys beside those of 0.6.0: `report` (the options, title filled in, `date`),
  `unchecked` [{module, code, message, inputs[]}], `changes`, `watched`, `method` {runs, first, last, network{direct|tor|proxy|none|unknown: runs}, modules
  [{module, title, title_ko, level, runs}], engine}, `files` [{name, sha256, size, first_seen}], and `number` ("E1") in each evidence entry. The number
  of a piece of evidence does not change when more is added. The local path of a file is no longer in any report.
* `mask` works on all data before anything is written: keys, ids, addresses, log. Each hidden subject becomes `[phone 1]`, `[e-mail 1]`, `[name 1]`
  (Korean: `[전화 1]`, `[이메일 1]`, `[이름 1]`), the same number everywhere in one file; numbers differ between files. Ids that are hashes of a value become
  `relation-1`, `finding-1`; MD5, SHA-1 and SHA-256 of a known e-mail address are hidden, too.
  Hidden: phone and e-mail items in any notation, everything else that has the usual form of a phone number or address; names: the values of
  `person`, `username` and `account` items (with the handle, the display name and the id of the account) and what stands behind a word like
  "이름:", "신고자:", "Name:", "Reported by:", before `<an address>`, or in the author fields of a file (`redact.labelled_names`, `names_of`).
  Family name first or last, joined, apart, with a middle name, an initial or "Mr.", in two fields (`{first_name, last_name}`), in Base64, percent,
  quoted-printable and punycode, with look-alike letters. **Not clear whether it is the person: hidden** ("이산화탄소" when the case has 이산).
  Not found: people who are not in the case, nicknames, a given name alone, a name in another script, places. A name that is also a word ("Mark",
  "이상", "news") is hidden only where it stands for the person. Pictures and evidence files are never changed. Page 1 of HTML and Markdown says this.
* With `names` hidden, the name of the case (its folder) is not shown either, unless it was generated.
* Hiding takes 300 s at most. Then `core.redact.MaskTimeout` (a `RuntimeError`, `code = "mask_timeout"`) and **no file at all**.
* A run whose checks all worked on this computer counts as `none` in `method.network`, whatever the network mode was.
* HTML and Markdown put the people first among the findings and leave out a list of contacts or a date that a labelled field of the document already
  shows with the same status. JSON keeps them all.
* Finding `taken` {file, time: "2026-05-01 18:12", zone: "+09:00" or "", value: "2026-05-01 18:12 (+09:00)"}: the clock of the camera, never
  converted; without an offset in the file `zone` is "" and nothing may be assumed.
* `run.start` in the audit log has `net` (direct|tor|proxy).

## 0.9.0: remove (docs/releases/0.9.0.md, A3)
```python
case.remove_entity(entity_id, *, actor) -> {"relations", "notes", "evidence", "files", "wiped"}   # LookupError, CaseBusy, PermissionError
delete_case(name, *, actor) -> None        # CaseNotFound (also for a symlink), InvalidCaseName, CaseBusy, PermissionError
```
`actor` is `gui` or `cli`. Close every open `Case` object first; `delete_case` does not ask, the caller does.
The audit log keeps type and value of a removed item; texts, notes and evidence of other items, and reports made before, can still name it. No secure erase.

## 1.0.0
* `CaseUnavailable` (code `case_unavailable`): disk full, no permission, input/output error, or a case of a newer version. `CaseDamaged` only for SQLITE_CORRUPT, SQLITE_NOTADB or an emptied database. Case lists carry `"unavailable": True`.
* `Case.entities(..., limit, offset, q)`, `Case.count_entities(q=None, type=None)`, `Case.verify_database()`.
* `Case.report` option `tz` (default `UTC`). It is kept apart from the draft, so that 0.9.0 can read the case. JSON has `evidence[].state`: `ok|missing|changed`.
* A run that ends through an error has status `error` and the reason in `stats.reason`.

## 1.1.0
* `case.settings["ai_web"]` (bool, default False): an AI may open public web pages in this case without asking each time
  (ai-gateway.md). `case.update_settings(ai_web=...)` only by `cli` or `gui`: every other actor gets `PermissionError`, and the audit log
  records it. Not a bool: `TypeError`. An import does not take it over (`not_taken_over`). `create_case` has no such argument.
* A page read by `open_page` is a run of the module `web.page`. It is in runs, history, evidence and reports, but not in `list_modules()`.

## 1.2.0
* Reports: each note has `by_ai` (bool) and `said` (certainty in words, or ""). `text` of a note by an AI is without `[sure]` and the like. HTML and
  Markdown write "written by an AI, not checked by a person". Notes of an imported case say that they came with the file, not that an AI wrote them.

## 1.3.0
* `case.settings["ai_images"]` (bool, default False): an AI may see the pictures of this case (ai-gateway.md, "Pictures"). The rules are those of `ai_web`:
  only `cli` or `gui` change it, every change and refusal is in the audit log, an import does not take it over.
* `case.settings["ai_web_pictures"]` (bool, read-only): set by the engine together with `ai_web`. False in a case where `ai_web` was turned on before 1.3.0:
  the question did not name pictures of pages then (ai-gateway.md, "Pictures").
* (1.4.0) `case.settings["ai_web_search"]` (bool, read-only): the same for the paid web search in Studio's chat, false where `ai_web` was turned on before 1.4.0.
  (1.7.0) `case.settings["ai_web_search_openai"]` (bool, read-only): the same for OpenAI, false where `ai_web` was turned on before 1.7.0.
* A picture of a page is evidence of the module `web.page` with `content_type` `image/png`.
