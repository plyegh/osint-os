# OSINT Studio — security design (role ⑫)

Scope: `tools/osint_os/studio/` (backend `server.py`, `security.py`, `streams.py`, `system.py`,
shell `shell.py`), `gui/` (frontend), `/usr/local/bin/osint-studio` (launcher).
Contract: `docs/contracts/studio-api.md`. UX rules: `docs/design/ux.md` §6.2, §8.3.

## Threat model (what we defend against)

| Threat | Defence |
|---|---|
| Other local users / processes talking to the backend | 127.0.0.1 only, random port, 256-bit token required on every `/api` request; the token exists only in the shell's memory and a pipe |
| Web pages in Firefox attacking the backend (CSRF, DNS rebinding) | exact `Host: 127.0.0.1:<port>` check (421 otherwise), `Origin` must equal the backend origin, `Sec-Fetch-Site` must be same-origin/none, no CORS headers at all, SameSite=Strict cookie, custom `X-OSINT-Studio: 1` header required for cookie-authenticated mutations (forces a pre-flight that is never answered) |
| Malicious collected data (XSS, spoofing) | everything rendered as React text nodes (no `innerHTML` / `dangerouslySetInnerHTML`), strict CSP (`script-src 'self'`, `style-src 'self'`, no inline anything, `object-src 'none'`, `form-action 'none'`, `frame-ancestors 'none'`, `base-uri 'none'`), control/bidi characters shown as `⟨U+202E⟩`, IDN shown with punycode + mixed-script warning, URLs never live links, evidence only ever served as `application/octet-stream` + `Content-Disposition: attachment` |
| Prompt-injected AI asking to do risky things | the AI cannot resolve approvals (backend resolves only as actor `gui` from the human path); approval cards per ux.md §6.2: Deny is default and focused, Esc = Deny, Approve only by a *trusted* click (`event.isTrusted`, so script `click()` never approves), 1.5 s arm delay on the client **and** on the server (confirm nonce must be ≥ 1.5 s old, single use, 15 min TTL), out-of-scope targets cannot be approved, ACTIVE needs an in-scope target + the "I am authorised" tick + a native zenity confirmation (outside the web content; refuses if no dialog can be shown) |
| A compromised web renderer | WebKit web-process sandbox (bubblewrap), ephemeral context (no disk cache/cookies/local storage), no plugins/WebGL/WebAudio/WebRTC/media/clipboard access/devtools, permission requests auto-denied, context menu disabled, navigation restricted to the backend origin, new windows never created, external URLs only after a **native** GTK confirmation → `xdg-open` |
| Secrets leaking | API keys are write-only (`POST /api/ai/keys/{p}` → libsecret via ⑪; collection-source keys `PUT`/`DELETE /api/sources/keys/{name}` → libsecret via `core.secrets_store`, names limited to `SOURCE_KEYS`, `GET /api/sources/keys` returns name/description/set only; never returned, provider listings are field-whitelisted, store exception texts are not forwarded, 422 bodies never echo the rejected input), token never in argv/env/URL/disk, uvicorn access log disabled (no query strings such as `?q=<target>` in logs), `Cache-Control: no-store`, `Referrer-Policy: no-referrer` |
| Resource exhaustion | 1 MiB request body limit (Content-Length and streamed; only `POST /api/cases/{name}/files` and `POST /api/cases/import` allow 512 MiB, streamed to disk after authentication, 256 MiB must stay free, 2000 files per case), chunked bodies refused, pydantic models with length limits and `extra="forbid"`, max 4 concurrent runs, SSE per-subscriber bounded queues (slow consumers are dropped and resume via `Last-Event-ID` from a 5 000-event ring), heartbeat every 15 s, `limit_concurrency=64` |
| Path traversal | evidence: `^[0-9a-f]{64}$` before touching the disk, resolved path must stay inside `<case>/evidence`, symlinks refused; reports: name regex + resolved-path check; case names validated by the engine |

## Token / session design

```
osint-studio (bash) ──exec──> shell.py (system python3 + gi)
   token = secrets.token_hex(32)                      # 256 bit, memory only
   pipe(r, w); spawn venv python -I -m osint_os.studio.server --port 0 --token-fd r
   write(w, token); close(w)                          # never argv / env / file
backend: read token from fd, close fd; keep only sha256(token); bind 127.0.0.1:0; print port
shell:  POST /api/session/bootstrap  (Authorization: Bearer token)   -> one-time code
        (plain http.client to 127.0.0.1 — never via a proxy)
        WebView.load_uri("http://127.0.0.1:<port>/auth#<code>")
page:   /auth (static, own JS file): read fragment, history.replaceState('/auth') at once,
        POST /auth/exchange {code} (Origin checked) -> Set-Cookie osint_studio_session=<random>;
        HttpOnly; SameSite=Strict; Path=/   then location.replace('/')
```

* The **long-lived token never reaches the page**, the URL bar, history or disk. The fragment
  is never sent to the server or logged; the one-time code is 256 bit, single use, valid 60 s,
  and the exchange endpoint locks after 5 failures. Its only consumer is the first page load.
* Exactly **one browser session** at a time: a new exchange revokes the previous cookie.
* The WebKit context is **ephemeral**: the cookie lives in memory and dies with the window.
* Bearer auth stays valid for programmatic clients holding the token (tests, the shell);
  cookie auth additionally needs `X-OSINT-Studio: 1` on non-GET requests.
* Why not inject `Authorization` via WebKit? Header injection on every request needs a
  WebKit web-process extension (C/GObject, runs inside the renderer). The cookie design gives
  the same property (credential not readable by page JS) without code in the renderer.

## Pictures, self-test file, file dialog (0.4.0)

* `GET /api/cases/{name}/thumbnails/{entity_id}` is where collected pictures reach
  the page (since 1.3.0 also the two ways under "Pictures and the AI"). Only regular JPEG/PNG files directly in `<case>/files` (no symlinks, at most 64 MiB and
  60 megapixels), decoded by ffmpeg with a fixed demuxer and decoder in the bubblewrap sandbox
  without network, re-encoded to a PNG of at most 320 px. The original bytes never reach WebKit;
  if anything fails there is no preview. CSP `img-src` is unchanged.
* `/run/osint-os/selftest.json` (root self-test) is read only when root owns it and nobody else can
  write it. Its results fill checks the desktop user cannot do; they never replace a fresh result.
* The GTK file dialog hands over only the files the user picked; the page never sees their paths.
* Input that looks like an identity or payment number (`sensitive` from `/api/detect`) is never
  started or typed automatically: the page sends a type only after the user chose one.

## Watches, exports, import, map (0.6.0)

* `POST /api/cases/import` streams the archive to a private file (0600, `.tmp-import-*`) in the cases folder (a disk;
  `/tmp` may be memory). Archives are checked one at a time, but uploads do not wait for each other, and one that
  sends nothing for 60 s is ended (also for `/files`). The file is deleted when the request ends, also when the browser goes away
  or the archive is refused; what a killed Studio left is removed at the next start after 6 hours. All checks of the hostile
  content are in `core/importer.py`; Studio forwards its `code`. An existing case is never touched: when the folder name
  is taken the new case gets a generated one.
* Exports are written to `<case>/exports` (0700/0600) and served like evidence: name regex, no symlinks, path stays inside,
  `application/octet-stream`, `attachment`.
* A watch is always passive (refused by the engine, 403). The automatic check is changed only by `PUT /api/watch/auto`
  from the settings page, beside the sentence about what repeated requests give away.
* The map is SVG path data inside the bundle (`gui/src/map/world.json`, made by `gui/scripts/make_world.py` from pinned,
  hashed files). There are no tiles; opening it sends no request besides loading its own script from 127.0.0.1.

## The page process ends, compilers, tools page, report (0.7.0)

* When WebKit's web process ends, the shell loads the page again and says so in its own bar (GTK, not the page). It keeps
  only the part after `#` of an address of its own origin and path `/`, checked against a fixed set of characters, in
  memory. `/auth#<code>` never matches. The third end within 120 s stops the attempts; [Try again] opens the start page.
* `JSC_useFTLJIT=0` and `JSC_useWasm=0`: no FTL and no WebAssembly compilers in the web process; the baseline and DFG
  compilers still make code there. 0.8.0 measured again whether all of JIT can go (`JSC_useJIT=0`), with its own graph
  layout. Booted ISO under QEMU without hardware virtualisation (many times slower than a real machine, so only the
  ratio counts), from the click to a finished picture:

  | | without FTL, WebAssembly | `JSC_useJIT=0` |
  |---|---|---|
  | start of Studio | 35 s | 84 s |
  | graph, 50 items | 24 s | 40 s |
  | graph, 300 items | 22 s | 47 s |
  | graph, 1000 items | 25 s | 88 s |

  On a computer (Xvfb, 4 CPUs) 300 items open in about 1.8 s with `JSC_useJIT=0` (52 s before the new layout), one step
  of zooming takes 130 to 285 ms. It works now, but everything in Studio takes two to three times as long. A script of
  a stranger would first have to run in the page (CSP, escaped text) and would then sit in WebKit's sandbox, so the
  default stays. Who wants the stricter setting starts `JSC_useJIT=0 osint-studio`; a value set by the user is kept.
* `POST /api/cases/{name}/entities` looks nothing up. The source address: http(s), no user name or password, no control,
  invisible or space characters. `file` and `image` are refused, so a typed path is never read.
* `GET /api/catalog` never holds restricted or dead items; texts and links in it are untrusted.
* Report options: refusals never repeat the text (it may hold the summary). The answer names what was masked.

## Things that are deliberately *not* possible

* No shortcut approves anything; no "approve all"; Approve is never auto-focused.
* No endpoint executes arbitrary commands. Subprocesses: `osint-net` (fixed argv forms, sudo:
  protection-raising NOPASSWD, weakening ones ask for the password via zenity `SUDO_ASKPASS`),
  self-test `run-all --json`, `xdg-open <validated http(s) URL>` (shell only), zenity.
* No external fonts, CDNs or network access from the page (`connect-src 'self'`, WebKit
  proxy mode "no proxy", navigation policy).

## Residual risks / follow-ups

* The page itself is trusted: an XSS in our own bundle could click Approve for DIRECT
  approvals (synthetic clicks are ignored, but a full renderer compromise could forge input).
  ACTIVE approvals additionally require the native zenity dialog (not reachable from the page).
* `/api/system/net` relies on role ③'s sudoers split; the GUI cannot weaken the firewall
  without the user typing the password into the system dialog.
* The shell was written against WebKit2GTK 4.1 / GTK 3 APIs and unit-tested without a
  display; the GTK part must be smoke-tested in the built ISO by ⑬ (`verify/`).

## Tests

* Backend: `tools/.venv/bin/pytest -q tools/tests/studio` (offline; `test_sources.py` fakes
  `core.secrets_store`).
* Frontend unit (jsdom): `cd gui && npx --no-install vitest run`.
* Offline headless e2e smoke (not part of pytest/CI; needs Node >= 22 and a `playwright`
  package with Chromium resolvable by `require`): `node gui/scripts/e2e-smoke.cjs`
  (or `cd gui && npm run e2e`). It starts the real backend through
  `gui/scripts/e2e_backend.py` with a random token on an inherited pipe, a temp
  `OSINT_CASES_DIR`/`XDG_CONFIG_HOME`/`HOME`, a seeded fixture case and an in-memory fake key
  store (the real keyring is never touched), then checks the token/Host/Origin guards, the
  one-time code exchange (HttpOnly + SameSite=Strict cookie, code stripped, replay refused),
  CSP, and that Settings → Source API keys renders, saves and removes a key without the value
  ever reaching the DOM; any page error, CSP violation or off-origin request fails it.

## Removing, deleting, the finished report, closing (0.9.0)

* `DELETE /api/cases/{name}/entities/{id}` and `DELETE /api/cases/{name}` (body `{"confirm": "<name>"}`, 422
  otherwise) are ordinary mutations: token, or cookie + `X-OSINT-Studio: 1`, `Host`/`Origin`/`Sec-Fetch-Site` checks.
  The engine refuses every actor but the investigator, and the AI gateway has no tool for either. 409 `run_active`
  while a run goes on. The page asks for the title of the case to be typed. Neither is a secure erase, and the
  dialogs say so. Previews in memory are dropped.
* `GET /api/cases/{name}/reports/{file}/view` shows a report in a frame. A report holds collected text, so it is
  treated as hostile: `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:;
  base-uri 'none'; form-action 'none'; frame-ancestors 'self'; sandbox` on this path only, and `<iframe sandbox="">`
  in the page. No script runs, nothing is loaded, it has an origin of its own (no cookie, no API). Links go
  through the native confirmation of the shell. Markdown is sent as `text/plain`; JSON is only saved.
  The page itself now has `frame-src 'self'` (was `'none'`); everything else of its policy is unchanged.
* Text that was typed and not saved is kept in the memory of the page only, never in local storage or on disk.
  Closing the window asks (`beforeunload`, shown by the shell as a native dialog with its own words). A page that
  does not answer within 2 s is closed.

## Idle connections, guides, Tor, time zone (1.0.0)

* `connections.py`: uvicorn counts idle connections against `limit_concurrency=64` too, so 70 of them, opened by any local
  program without a token, made Studio answer 503. A new connection that stays silent for 10 s is closed, and
  of more than 24 idle ones (half a request counts as idle) the one that was silent longest. A running request or event stream is never closed.
* `GET /api/docs/{GUIDE|INSTALL}/view` serves the offline guides of the image from one fixed folder (names and languages
  are fixed lists) with the same closed policy and `<iframe sandbox="">` as a finished report.
* `third-party.txt` is written by the vite build and shown as text.
* `GET /api/approvals` opens no case whose database files are unchanged since nothing was waiting in it. A database that
  was written within the last 2 s is always read, so a coarse file clock hides no approval.
* A case that cannot be opened now (disk full, no permission, in use) answers 503 `case_unavailable` and is never called
  damaged, so nobody replaces a sound case by an old backup.
* The dialog before a link opens in Firefox says that Firefox does not use Tor. In `tor-strict` it offers no opening,
  also in the native dialog of the shell. In the shell only the native dialog asks, unless the address mixes scripts. When the network mode is not known, the text for a direct connection is used.
* The time zone is a name checked against a pattern and `zoneinfo`; the browser's own zone is never used or sent.

## The AI beside the case (1.1.0)

Claude Code or Codex, unmodified, in a terminal (VTE) that the shell puts beside the page. It is no part of the page.

* **What the page can do**: send one message, `{open: claude|codex, case}` or `{close: true}`, through the WebKit message handler `assistant`.
  `assistant_request` accepts exactly these keys, two fixed program names and a case name by pattern, 1024 characters at most, and drops the rest. The
  page gets back only which program is open and for which case (event `osint-assistant`). It cannot type into the terminal, read it, or choose an argument.
* **What is started**: a fixed argument list, `/usr/bin/env -i … /usr/local/bin/osint ai <name> --case <case>`, no shell. The environment has home,
  user, language, `XDG_RUNTIME_DIR`, `PATH` and `TERM`, but no display, no session bus and nothing else of Studio. `osint ai` goes through `sudo` to the user
  `osint-ai` (ai-gateway.md, "Privilege separation"), whose launcher checks both names again and builds its own environment.
* **What the program may read** is decided by the gateway for each call, not by the pane. The case name is information for the model, not a right:
  without `allow_external_llm` the gateway shows it nothing of the case.
* **Consent**: the page asks for `allow_external_llm` and `ai_web` in one question, before the first start in a case. Both are ordinary case settings: changed as
  actor `gui`, in the audit log, never by an AI. The question about web pages in the chat (`ai_web_required`) changes the same setting.
  Pictures (`ai_images`, 1.3.0) are a question of their own, see "Pictures and the AI".
* **Text in the terminal is untrusted.** Links hidden behind other text (OSC 8) are off. Only a visible http(s) address can be clicked; it is put
  together over broken lines, checked by `external_ok`, and opens after the native question like every other link; with `tor-strict` it is not opened.
  Copy and paste happen only on Ctrl+Shift+C and Ctrl+Shift+V.
* **The password** for the first download is typed into `sudo` in the terminal. The page does not see it.
* Closing the pane or the window ends the program.
* No new listener and no new REST endpoint.

Residual:

* A fully compromised page could turn the two case settings on and open the program, which it can do through the API anyway. It still cannot give the
  program a task. It could also open the pane or take the keyboard focus from it while you type (accepted: low).
* VTE parses what the program prints, in the process of the shell. The program shows collected text, so an error in VTE would be reached by it.
* Text on a page can still mislead the model. The limits for that are in ai-gateway.md ("What an AI may put into an address or name").
* On a system without `gir1.2-vte-2.91` the handler does not exist, and the page shows the command for a terminal.

## Pictures and the AI (1.3.0)

* **Consent**: `ai_images` is off until the investigator turns it on: a box in the first question (never ticked in advance, shown only when the case has a
  picture or a file), a switch in the AI panel and in the case settings, the question in the chat (`ai_images_required`), or the note about a refusal. Each of
  them shows the same words before the change: with an outside AI the pictures go to its company; nothing in a picture can be hidden, so an identity card, a card
  number or a face is seen as it is; place and time stored in the file are not sent. "Allow both" in the first question never means pictures. An ordinary case
  setting: actor `gui`, audit log, never by an AI, never by an import.
* **The note about a refusal**: `ai-notes` has `refused`, the settings among `ai_web` and `ai_images` that are off and that a program beside the case
  (`mcp:*`) was refused for within the last hour, after the last decision of the investigator. It is read from the audit log; no text of the AI is shown. An AI
  can make the note appear by asking. It can neither change its words nor the setting, and × silences it for this window.
* **Web search of the AI company in the chat** (`tool_call` / `tool_result` named `web_search`, `sources`): offered only with `ai_web` in force, `allow_ai_web` included,
  and where it was turned on since the question named this company (`ai_web_search` for Anthropic, 1.4.0; `ai_web_search_openai`, 1.7.0): each search costs.
  Titles and addresses come from strangers: shown as text, http(s) addresses without credentials only, no live link, **Open** goes through the dialog like every
  other address. The words are always in sight and in the audit log, identity and payment numbers left out there.
* **What the AI has seen** (`tool_result.result.pictures`): the page takes `image/jpeg` and `image/png` only, checks base64, first bytes, size and hash format, and
  puts them into an `img` as a `data:` address (CSP `img-src 'self' data:`, unchanged). At most 4 for one call, the newest 20 of a chat. They are marked as
  collected data.
* **Evidence that is a picture** (`GET …/evidence/{sha256}/preview`): only evidence of this case whose hash is still right, by the rules of the previews
  above, as a new PNG of at most 800x2500 px and 8 MB. The original file never reaches WebKit. All previews in memory together: 32 MB.

Residual: a picture that was sent cannot be taken back; turning the setting off counts from the next call. A picture can show text that looks like a message
of Studio; it stays in its frame, under "What the AI has seen" or "Preview of the evidence".
