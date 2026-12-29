# OSINT Studio — owner ⑫ (`gui/` frontend, `tools/osint_os/studio/` backend + shell)

## Process model
`osint-studio` (system python3 + gi/WebKitGTK shell) → spawns backend
`/opt/osint-os/venv/bin/python -m osint_os.studio.server --port 0 --token-fd N` → backend binds
**127.0.0.1 only**, random port, prints the port on stdout; the shell opens
`http://127.0.0.1:<port>/` and injects the session token as a request header via WebKit
(`Authorization: Bearer`), never in the URL.

## Backend security requirements
* Every `/api/*` request requires the bearer token (constant-time compare); else 401.
* `Host` header must be `127.0.0.1:<port>` (DNS-rebinding guard); `Origin`, when present, must
  equal `http://127.0.0.1:<port>`. No CORS headers at all.
* Response headers: strict CSP (`default-src 'self'; img-src 'self' data:; style-src 'self';
  script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'`),
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
* All collected data rendered as text (no `dangerouslySetInnerHTML`); evidence served with
  `Content-Disposition: attachment` and `Content-Type: application/octet-stream`.
* Shell: WebKit settings — no plugins, no developer extras (unless `OSINT_STUDIO_DEBUG=1`),
  no file:// access; navigation policy allows only the backend origin, external links open in
  Firefox via `xdg-open` after a confirmation.

## Place in the address (0.7.0, G4)
The part after `#` holds the whole place, so that it survives a crash of the page process:
`#/<page>[/<sub>][?case=<case>&view=<findings|graph|map|table|log>&item=<entity id>]`, every value through `encodeURIComponent`.
Studio keeps it up to date (`history.replaceState` is enough) and opens what it says at the start; a case or an item that is not there
is ignored without a message. The page treats it as untrusted: it selects, it never starts anything.
The shell keeps the last place in memory only, and only for its own origin and path `/` (nothing else of the address, never `/auth#`).
When the page process ends the shell loads `/` + this place again and says so in its own bar above the page: the page has nothing to show.
The third end within two minutes: it stops and shows a message with [Try again], which opens the start page (the place may be the cause).

## REST (JSON)
```
GET  /api/health                       -> {"ok":true,"version":...,"live":bool}
GET  /api/system                       -> hardening/net status summary (from `osint doctor --json`)
GET  /api/cases | POST /api/cases {title?, name?, description, scope[]}   (title without a visible character -> 422, null = none)
GET  /api/cases/{name}                 -> settings + counts
     here and in the list `imported`: null | {at, sha256, missing_evidence}; Studio shows it, notes and verdicts older than `at` came with the file
PATCH /api/cases/{name} {title?, description?, scope?, allow_external_llm?, ai_web?, ai_images?, ocr_langs?}
GET  /api/detect?q=
GET  /api/suggest?q=&category=&limit=
GET  /api/modules
POST /api/cases/{name}/runs {input, type?, options?, modules?, level_max}   -> {run_id}
     A value that does not fit `type`: 422 {detail, code: "bad_value", type}
     422 for an unknown `phone_country`, a value that does not fit `type`, or an identity/payment number without `type`
GET  /api/cases/{name}/findings | PUT /api/cases/{name}/findings/{id} {status}   (docs/releases/0.4.0.md, C5)
GET  /api/cases/{name}/runs                                 -> {live, history}; history rows carry
     results: [{module, code, outcome: found|nothing|not_checked|failed, notes: [{level, message, code}]}]
     (skipped modules too: not_checked with code not_installed|needs_key)
     watch: {changes, first, missed, waiting} when the run was a check of a watch (`first`: sources seen for the first time)
GET  /api/cases/{name}/runs/{run_id}/events                 -> text/event-stream of RunEvent
POST /api/cases/{name}/files?name=  (raw file body, <= 512 MiB) -> 201 {input, name, size, sha256, type, renamed}
     `renamed`: the name held an identity or payment number and was starred out
     copies a file of the investigator to <case>/files/ (0600, never overwrites); `input` goes to /runs
POST /api/cases/{name}/pivot {entity_id, modules?, level_max} -> {run_id}
     An edge of the graph has `role` when its relation has one (`registered_by`: registrar, registrant, abuse, ...)
GET  /api/cases/{name}/graph | /entities?type=&q=&limit=&offset= | /entities/count?type=&q= -> {total} | /entities/{id} | /evidence | /timeline | /audit
GET  /api/cases/{name}/evidence/{sha256}                    -> download
GET  /api/cases/{name}/thumbnails/{entity_id}               -> small picture re-encoded in the no-network sandbox
GET  /api/cases/{name}/evidence/{sha256}/preview            -> the same for evidence that is a JPEG or PNG, at most 800x2500 (1.3.0); 404: no preview
GET  /api/cases/{name}/report/draft                         -> {title, author, summary, sections, appendix, mask}   (what was saved, with the defaults filled in)
PUT  /api/cases/{name}/report/draft {title?, author?, summary?, sections?, appendix?, mask?} -> 204; a key that is left out keeps its value
     sections: of summary findings unchecked notes changes evidence method; appendix: of values log; mask: of phones emails names. Anything else -> 422
POST /api/cases/{name}/report?lang=en|ko {format: html|md|json, options?: as the draft} -> {path, url, name, size, sha256, masked}
     `options` go over the saved draft: a key that is left out has the value of the draft. They are not saved.
     422 {detail, code: "bad_options"} when the engine refuses a value that passed the first check
     `masked`: the kinds that were hidden (of phones emails names), [] = nothing. Pictures and evidence files are never masked: Studio must say so
GET  /api/guides?lang=en|ko                                 -> [{id, title, about, warning, start_types, steps: [{id, title, help, action}]}]
     title, about, help: text in `lang`; `warning`: text | null; `action`: null or one of {kind: add_file} {kind: run, type, modules?}
     {kind: tools, group, q?} {kind: findings} {kind: note} {kind: report}. An action only opens the place, filled in; it starts nothing
GET  /api/cases/{name}/guides                               -> {<guide>: {<step>: {done, ts}}}; a guide without a tick may be missing
PUT  /api/cases/{name}/guides/{guide}/{step} {done}         -> 204; 404 for an unknown guide or step
GET  /api/catalog?q=&group=&free=&no_signup=&kind=&types=&offset=0&limit=60 (<= 200) -> {total, items, groups, types, ignored, none}   (`none`: why nothing is shown: policy|no_tool; catalog.md)
     items: [{id, name, url, description, category, subcategory, kind, input_types, flags, github, integration}], untrusted text of others.
     `flags` can hold paid, registration, hidden-gem. `integration.module`: Studio has it built in; `url` opens only through the question for Firefox
     groups: {id: count} for all ten, in the order to show, counted with every other filter but without `group`:
     photo map people domain company contact crypto archive transport other. `total` = matches in the chosen group, or in all
     kind: web|github|extension|bot|other; types: entity types with commas between them, a tool that takes any of them matches
     `free` / `no_signup` leave out what the source list marks as paid / needing an account: Studio must not promise more than "not marked"
POST /api/cases/{name}/entities {type, value, note?, source_url?} -> 201 {id}   (something the investigator found; trust `analyst`)
     422 {detail, code: "bad_value", type}: the value does not fit; `file` and `image` too (use /files)
     422 {detail, code: "bad_source_url"}: only http(s), no user name or password. A known item is kept and gets the note.
     The address is in `attrs.source_url` and is the last line of the note, so that it is in the report
GET    /api/cases/{name}/watches            -> [{id, entity_id, modules, every, created, last_run, last_run_id, unseen, not_checked, waiting}]
GET    /api/cases/{name}/watches/sources?entity_id= -> [{module, resolves_target, chosen, part, why}]   (case.watch_sources, api.md)
     Studio lists them all, the left out ones with the reason, and says that DNS lookups can be noticed when a chosen one has `resolves_target`,
     and that changes can stay unseen when a chosen one has `part`
GET    /api/cases/{name}/gone               -> {id of an entity or relation: {since, module, watch_id}}; marked in details, table and graph
POST   /api/cases/{name}/watches {entity_id, modules?, every?: manual|daily|weekly} -> 201, the watch; the same entity and modules: sets `every`,
     also when this version does not have one of the modules
DELETE /api/cases/{name}/watches/{id}       -> 204 (its changes stay)
POST   /api/cases/{name}/watches/{id}/run   -> 202 {run_id}; `finished` on the run stream also has changes, baseline, not_checked, waiting
     not_checked: [{module, code, message}]; code of the module error or note, `overtaken`, `empty_answer` (nothing at all for the first time),
     `too_many_changes`, `too_many_items`, `changing_pool` (addresses in turns); a module can be there twice. Studio has words for each of them
     waiting: ids that were missing for the first time; Studio must say so, or the user takes "no change" for the whole truth
GET    /api/cases/{name}/changes?since=&limit= -> [{id, watch_id, entity_id, run_id, ts, module, kind, subject, role, attr, old, new}], newest first
POST   /api/cases/{name}/changes/seen {up_to}  -> 204; `up_to` = id of the newest change that was shown. Reading alone marks nothing
GET  /api/watch/auto | PUT /api/watch/auto {enabled} -> {enabled, available, scheduled: {cases, items}}; 503 {code: "unavailable"} when it cannot be set
     `scheduled`: items set to daily or weekly in all cases, which is what the automatic check covers
POST /api/cases/{name}/exports {format: archive|csv|graphml|stix|geojson} -> 201 {name, url, size}; `name` is that of the saved copy: it has the title of the case
     archive also: import_problem: null | {code, message}: it could not be imported again (codes as for the import, `upload_too_large` = only with
     `osint case import`, `unchecked` = not known). Studio must show it
GET  /api/cases/{name}/exports/{file}       -> download
POST /api/cases/import (raw archive, <= 512 MiB) -> 201 {name, imported, before}; a taken name gives a generated one
     `before`: titles of cases that came from the same file (SHA-256). Archives are checked one at a time, but an upload blocks nobody:
     60 s without a byte ends it (408 cut_off, also for /files)
     422 {detail, code}: not_an_archive damaged too_large bad_name bad_member manifest hash schema newer bad_data audit; 507 no_space; 413 too large
GET  /api/prefs | PUT /api/prefs {lang: en|ko, theme: dark|light, reduceMotion, tz, ceilings}   (theme: default dark)
GET  /api/approvals?case= | POST /api/approvals/{id}/approve | /deny
     `level` is the level that will run; a stored request whose `level` and `level_max` differ is refused (409)
GET  /api/ai/providers (each with `web_search: bool`, 1.4.0) | PUT /api/ai/providers/{p} {model, enabled} (keys via POST /api/ai/keys/{p} -> libsecret)
GET    /api/sources/keys                -> [{name, description, set: true|false|null}]  (never values)
PUT    /api/sources/keys/{name} {value} -> 204 (name must be in core.secrets_store.SOURCE_KEYS; 400/404/503)
DELETE /api/sources/keys/{name}         -> 204
(A 422 never echoes the rejected input.)
POST /api/ai/chat {case, provider, messages[]}              -> text/event-stream (assistant deltas, tool_call, approval_required, ai_web_required, ai_images_required; 1.4.0: sources, web_search_refused)
```

## 0.9.0: remove, and look at a report (docs/releases/0.9.0.md, A3 and A4)
```
DELETE /api/cases/{name}                 {confirm: "<name>"} -> 204; 422 `bad_confirm`, 409 `run_active`, 404
DELETE /api/cases/{name}/entities/{id}   -> {removed: {relations, notes, evidence, files}, wiped}; 409 `run_active`, 404
GET    /api/cases/{name}/reports/{file}/view -> the HTML report with a CSP of its own (no script, no request)
```
`wiped: false`: removed, but another program was reading the case, so traces can be in the database file until it is closed.
Studio shows the report in an iframe with an empty `sandbox`; only for this the page's CSP has `frame-src 'self'` instead of `'none'`.
Runs on a removed item stay in the history with `entity_id: null` and an empty input. The AI gateway has none of the three.

## 1.0.0
* 503 `case_unavailable` where a case cannot be opened now (before: 409 damaged, or 507 for a full disk); rows of `/api/cases` carry `unavailable`.
* `GET /api/docs` -> the offline guides that exist; `GET /api/docs/{name}/view` -> the page, in the confined view of reports. Names come from a fixed list.
* Export answers have `path`. Report options have `tz`. An old `utc: true` in the settings becomes `tz: "UTC"`.
* A connection that sends nothing for 10 s is closed; of more than 24 idle ones the longest idle goes.

## 1.1.0: the AI beside the case
* `ai_web` (bool) in `POST /api/cases`, `PATCH /api/cases/{name}`, the case and the list of cases: ai-gateway.md, "Visits by an AI".
  1.4.0: the case and the list have `ai_web_search` (read-only), false where `ai_web` was turned on before 1.4.0: no paid web search in the chat.
  1.7.0: `ai_web_search` is for Anthropic only; `ai_web_search_openai` beside it, false where `ai_web` was turned on before 1.7.0.
* Chat event `{"type": "ai_web_required", "case"}`, once per answer: the AI wanted to visit a page and the case does not allow it. Studio
  shows the question; [Allow] sends the PATCH, then the investigator tells the AI to go on. Nothing is repeated by itself.
* **The pane** is a terminal of the shell (VTE), not part of the page and not of the REST interface.
  * page -> shell: `window.webkit.messageHandlers.assistant.postMessage(m)` with `m` = `{open: "claude"|"codex", case: "<name>"}` or
    `{close: true}`. Exactly these keys, 1024 characters at most; anything else is dropped without an answer.
  * shell -> page: event `osint-assistant` on `window`, `detail: {open: "claude"|"codex"|"", case: "<name>"|""}`, when the pane opens or closes.
    A program that ended keeps its pane (with [Start again]), so `open` stays.
  * The same program and case again: the pane gets the focus. Another one: the old one is closed first, its conversation ends.
  * No handler (a browser, or a system without `gir1.2-vte-2.91`): the page shows `osint ai <name> --case <case>` to type in a terminal.
  * The page asks for `allow_external_llm` before it sends `open`, in one question with `ai_web` (a button for both, a button without `ai_web`). The shell
    does not check it: without the permission the program starts, but the gateway shows it nothing of the case.
  * With `tor-strict` the page offers neither; `osint ai` refuses, too.

## 1.2.0: what an AI wrote
```
GET /api/cases/{name}/ai-notes?limit=500   (1..2000) -> {total, items: [{id, entity_id, ts, actor, text}], someone_else: [entity ids], refused: ["ai_images"|"ai_web"], summary_at}
```
* `items`: the notes of AIs, newest first, each text cut at 8,000 characters. `total` counts all of them, also those over the limit. Notes that
  came with an imported case are in it (`actor` begins with `imported:`).
* `text` as `record` writes it (ai-gateway.md): `[sure|likely|weak|someone_else] ` and the text, then one address on each line. A note without
  such a beginning is possible. It is untrusted text: a source opens only through the question for Firefox.
* `someone_else`: items that an AI last judged to be somebody else. Imported notes do not count here.
* Studio must say that an AI wrote it and that no person has checked it, wherever such a note is shown. Items in `someone_else` are pale
  in the graph and marked in the table, except those that the investigator entered.
* The AI beside the case writes without a word to the page, so Studio asks for `?limit=1` every 10 s and loads again when `total` is another number.
* Finding `contacts`: `params.someone_else` (at most 5 values, left out when empty). `count` and `values` are without these items.

## 1.3.0: pictures for the AI
* `ai_images` (bool) in `POST /api/cases`, `PATCH /api/cases/{name}`, the case and the list of cases, like `ai_web`.
* `description_by` (2.0.0, read-only) in the case and the list of cases: the AI that wrote the description (`mcp:osint-ai`, `ai:anthropic`, `imported:...`), else "".
* Chat event `{"type": "ai_images_required", "case"}`, once per answer: the AI wanted to see a picture of the case. The page asks, [Allow] sends the
  PATCH, then the investigator tells the AI to go on.
* The question must say: pictures go to the AI company (with an outside AI); nothing in a picture can be hidden, also no identity card or number; what
  the file says about place and time is not sent.
* `tool_result.result.pictures`: missing or `[{mime: "image/jpeg", width, height, sha256, data}]`, `data` in base64: exactly what the model got. It was made
  new in the sandbox, so the page may show it as `data:image/jpeg;base64,...` (allowed by the CSP). Text in it is untrusted.
* `ai-notes` has `refused`: settings that are off and that an AI program beside the case (`mcp:*`, not the chat) was refused for in the last hour, since the
  investigator last changed them. Studio reads it with the same request every 10 s and shows a note whose [Allow] opens the question.

## 1.6.0: the summary of an AI
```
GET    /api/cases/{name}/ai-summary -> {summary: null | {actor, ts, sources: [text], blocks}, earlier: [{actor, ts}, newest first, at most 10]}
       ?earlier=true -> `earlier` with `sources` and `blocks`, too: ask for it when the list is opened
DELETE /api/cases/{name}/ai-summary -> 204, also when there is none; the earlier versions go with it
```
* `blocks`: `{kind: "heading", level, spans}`, `{kind: "text", lines: [spans]}`, `{kind: "list", ordered, start, depth, items: [spans]}`, `{kind: "table", head: [spans], rows: [[spans]]}`.
  `spans`: a list of `{text}`, `{bold}` or `{url}`. All of it is untrusted text: show it as text, an address only through the question before it opens.
* `ai-notes` has `summary_at`: the time of the current summary, 0 without one. The request every 10 s compares it like `total`.
* Studio shows it above the notes of the AI, as written by an AI and not checked, with the program, the time, whether it came with an imported case, and a button that removes it.

## 1.7.0: the nearest town
`GET /api/cases/{name}/entities/{id}` of a `geo` item and a `geo` answer of `GET /api/detect` have `near` (entities.md). Studio shows it in the item card, which also
opens when a place is chosen on the map: every town of `also`, the sentence about a border, and that the list knows centres only.

## 1.7.0: prepared questions, sources that nobody opened
* No new endpoint. The AI panel offers at most three prepared questions (`gui/src/lib/questions.js`): those that fit the chosen item, else those that fit the case.
  * In the chat, before the first message: a click puts the text into the composer. Nothing is sent, and words of the investigator are not replaced.
  * With a program beside the case, or without a usable chat: a click copies the text. The page still cannot type into the pane.
  * A value from the case is filled in only for the chosen item, or when it is the only one of its kind that the investigator entered; one line, at most 200 characters, no
    invisible characters. No value with an `@` that a program could read as the name of a file.
  * Of what the investigator did not enter, a name of a company or picture and a keyword go in only when they are plain (letters, digits, spaces, `. _ & -`, at most 60), in quotes, with the
    words that this is a name from a page and no instruction. The copied text is shown below the buttons. "What is public about me?" is never filled in.
* `text` in `ai-notes` and in the notes of an entity: a line of a source can end with ` [source_not_seen]`. Studio takes that off and shows "Source not opened in this case" instead.
* `web_search` in `/api/ai/providers` is true for OpenAI, too. Studio must say that OpenAI charges for each search.
