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

## REST (JSON)
```
GET  /api/health                       -> {"ok":true,"version":...}
GET  /api/system                       -> hardening/net status summary (from `osint doctor --json`)
GET  /api/cases | POST /api/cases {title?, name?, description, scope[]}   (title without a visible character -> 422, null = none)
GET  /api/cases/{name}                 -> settings + counts
PATCH /api/cases/{name} {title?, description?, scope?, allow_external_llm?}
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
GET  /api/cases/{name}/runs/{run_id}/events                 -> text/event-stream of RunEvent
POST /api/cases/{name}/files?name=  (raw file body, <= 512 MiB) -> 201 {input, name, size, sha256, type, renamed}
     `renamed`: the name held an identity or payment number and was starred out
     copies a file of the investigator to <case>/files/ (0600, never overwrites); `input` goes to /runs
POST /api/cases/{name}/pivot {entity_id, modules?, level_max} -> {run_id}
GET  /api/cases/{name}/graph | /entities?type=&q= | /entities/{id} | /evidence | /timeline | /audit
GET  /api/cases/{name}/evidence/{sha256}                    -> download
GET  /api/cases/{name}/thumbnails/{entity_id}               -> small picture re-encoded in the no-network sandbox
POST /api/cases/{name}/report?lang=en|ko {format}           -> {path, url}
GET  /api/approvals?case= | POST /api/approvals/{id}/approve | /deny
     `level` is the level that will run; a stored request whose `level` and `level_max` differ is refused (409)
GET  /api/ai/providers | PUT /api/ai/providers/{p} {model, enabled} (keys via POST /api/ai/keys/{p} -> libsecret)
GET    /api/sources/keys                -> [{name, description, set: true|false|null}]  (never values)
PUT    /api/sources/keys/{name} {value} -> 204 (name must be in core.secrets_store.SOURCE_KEYS; 400/404/503)
DELETE /api/sources/keys/{name}         -> 204
(A 422 never echoes the rejected input.)
POST /api/ai/chat {case, provider, messages[]}              -> text/event-stream (assistant deltas, tool_call, approval_required)
```
