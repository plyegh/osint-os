# OSINT Studio — UX specification (v0.1)

Owner: ⑭ design · Implementer: ⑫ GUI (`gui/`, `tools/osint_os/studio/`) · Contracts:
`docs/contracts/studio-api.md`, `api.md`, `entities.md`, `ai-gateway.md`.
Tokens: `docs/design/tokens.css` (import it first; never hard-code colours or sizes).
Wireframes: `docs/design/wireframes/` (ASCII, 1280×800 unless noted).

Design principles, in priority order:
1. **Safe by default, visible always.** Collection level, network mode and case scope are on
   screen at all times. Anything that touches the target or leaves the machine is explicit.
2. **Evidence first.** Every fact links to its source module and evidence hash in ≤ 2 clicks.
3. **Collected data is untrusted.** Rendered as plain text, never as markup/links that open
   by themselves; IDN/homoglyphs exposed (§8.3).
4. **Calm UI.** One accent colour, dark surfaces, motion only to explain change.
5. **Keyboard-complete.** Every action reachable without a mouse — except *approving* risky
   actions, which needs a deliberate, focused activation (§6).

---

## 1. Information architecture

```
OSINT Studio
├── Cases (dashboard, wireframes/02)            GET /api/cases
│   └── New case dialog                          POST /api/cases
├── Investigate  (per case)
│   ├── Omni input → detect → suggest → run      /api/detect, /api/suggest, POST …/runs
│   ├── Graph view | Table view (same data)      …/graph, …/entities
│   └── Inspector (right dock tab)               …/entities/{id}
├── Evidence     (per case)                     …/evidence, …/evidence/{sha256}
├── Timeline & audit (per case)                 …/timeline, …/audit
├── Reports      (per case)                     POST …/report
├── AI panel (right dock tab, any page)  Ctrl+J  /api/ai/*, /api/approvals
├── Start, Guides, Tools (0.7.0, docs/releases/0.7.0.md)
└── Settings
    ├── Security status                          GET /api/system
    ├── Network (Direct / Tor / Tor-strict)
    ├── AI providers & keys                      /api/ai/providers, /api/ai/keys/{p}
    ├── Case defaults (level_max, external LLM)
    ├── Appearance & language (reduced motion, density, 한국어/English)
    └── About (versions, licences, SBOM link)
First-run wizard (separate window, once)  — §3.1
```

## 2. Layout

### 2.1 App shell (all pages)

```
┌──────────────────────────────────────────────────────────────────────────────────────────┐
│ TopBar 48px: [≡ mark] [Case ▾ acme-2026] [ Omni input  ⌘K  ……………… ] [● Direct] [◆ OK] [⚑ 2] [AI] │
├────┬──────────────────────────────────────────────────────────────┬──────────────────────┤
│Nav │ Page content (fluid, 12-col grid, 24px gutters,              │ Right dock 400px     │
│rail│ max 1200px for forms/tables; graph is full-bleed)            │ tabs: Inspector | AI │
│64px│                                                              │ resizable 320–560    │
│    │                                                              │ collapsible (Ctrl+J) │
├────┴──────────────────────────────────────────────────────────────┴──────────────────────┤
│ StatusBar 28px: run state · modules 7/12 · 143 entities · level ≤ PASSIVE · Tor: off · UTC │
└──────────────────────────────────────────────────────────────────────────────────────────┘
```

* Minimum window 1024×640 (VM default 1280×800). < 1280 px: right dock overlays content
  (elevation 3, scrim none) instead of pushing it. Nav rail expands to 232 px on hover/focus
  only when width ≥ 1440 px.
* Landmarks: `header` (TopBar), `nav` (rail), `main`, `aside` (dock), `footer` (StatusBar).
* TopBar right cluster is fixed order: **network mode pill → security status → approvals
  counter → AI toggle**. The network pill and approvals counter are never hidden.
* The **level ceiling** of the current case/run is always visible (StatusBar + run button).

### 2.2 Spacing & density
4 px base (`--space-*`). Default density: table row 36 px, list row 40 px, input 36 px,
button 32 px (min hit target 32 × 32). Compact density (Settings → Appearance): rows 28 px.

## 3. Key flows

### 3.1 First run (wizard, `osint-firstboot.desktop`; ③ owns autostart, ⑫ the window)
Wireframe: `wireframes/01-first-run.md`. Modal window 720×560, stepper on top, Back/Next
bottom-right, "Skip for now" only where marked. Steps:

1. **Welcome** — what OSINT OS is, 3 bullets: passive by default · everything is logged ·
   you are responsible for legal use. Language switch (한국어 / English) here.
2. **Security notes** (cannot skip; "I understand" checkbox enables Next) — VM isolation
   facts from guideline §8.2: keep shared folders and drag-and-drop off, clipboard sharing off unless
   needed (own step in the shipped wizard since 1.1.0, only with a SPICE port, off by default); NAT not
   bridged; levels explained with the three LevelBadges; no breach DB / face recognition.
3. **Change password** (cannot skip on installed systems; on live sessions shows "changes
   are lost at shutdown unless you use persistence" and allows skip). Two fields + strength
   meter following `libpam-pwquality` rules; errors inline under the field; Caps-Lock hint.
4. **Network mode** — three radio cards: **Direct** (default, fastest, your IP visible to
   sources), **Tor** (OSINT traffic through Tor; some sources block Tor), **Tor-strict**
   (everything through Tor, non-Tor egress blocked; slowest). Each card states *who can see
   what*. Applying calls the privileged helper (③, `osint net tor on|off`), shows progress
   ("Connecting to Tor… 45 %") and a verification result.
5. **AI assistants (optional)** — provider cards (Claude, OpenAI, Grok, Local/Ollama) with
   "Set up later" as the primary path. Explains: keys go to the OS keyring; sending case
   data to an external LLM is **off per case** until you turn it on.
6. **Done** — summary list with ✓/• per step and "Open OSINT Studio".

### 3.1b Start screen "What do you have?" (contract D4, `gui/src/components/Start.jsx`)
Shown on Investigate when no case is open or the open case is empty, and first when there are no cases yet. No route of
its own. One tile per kind of input (4 × 4, fits 1024 × 640). A tile sets the type and moves the focus to the top input, where an
example stands as placeholder; Photo and Document open the file picker. Nothing runs before Enter or the run button. Text that was
typed but not used yet stays. Tiles are plain buttons in tab order.

### 3.2 Start an investigation from a single input
Wireframe: `wireframes/03-investigate.md`.

1. User focuses the **Omni input** (`/` or `Ctrl+K`) and types/pastes anything
   (e.g. `example.com`, `203.0.113.7`, `@alice`, `+82 10…`, a hash).
2. Debounced 250 ms → `GET /api/detect?q=`. A **TypeChip** appears inside the input on the
   left: entity icon + type name ("Domain"). If several types are possible, the chip is a
   menu ("Domain ▾ · also: Username"); best guess pre-selected. Undetectable → chip
   "Keyword" (always valid) + helper text "Treated as a keyword search".
3. Below the input a **SuggestionPanel** opens (popover anchored to input, max 480 px tall):
   * Section **Modules** (`/api/modules` filtered by input type): rows with checkbox,
     name, one-line description, **LevelBadge**, availability ("needs subfinder" in muted
     text with "Install…" link to Settings → Tools). Passive modules pre-checked; direct and
     active rows unchecked and, if above the case's level ceiling, disabled with the reason
     ("Above this case's limit — change in case settings").
   * Section **Catalog tools** (`/api/suggest`): links to cipher387 catalog entries, opened
     via the external-link confirmation (§8.3). Never auto-opened.
4. Primary button text states the consequence: **"Run passive · 9 modules"** /
   **"Run with direct · 11 modules"** (button turns to warning style when any direct module is
   checked; active cannot be started from here without the case scope check — §6.4).
   `Ctrl+Enter` = run. → `POST /api/cases/{case}/runs` → `{run_id}`.
5. No case selected → the input still works; running opens the New case dialog prefilled
   with a suggested name (`example-com-2026-12-09`).

### 3.3 Results streaming
* SSE `…/runs/{run_id}/events`. StatusBar shows `Running · 4/9 modules · 37 entities`
  with a determinate progress bar (modules done / total).
* **ResultsStream** (Table view, and a collapsible bottom sheet in Graph view) prepends
  findings grouped by module; new rows get a 2 s accent left-border highlight (static badge
  "new" under reduced motion). Auto-scroll only if the user is at the top; otherwise a pill
  "23 new results ↑" appears.
* Graph: new nodes are added with an incremental layout (existing nodes keep positions);
  max one layout pass per 1 s while streaming.
* Module errors (`ModuleError`) appear inline as a muted row with ⚠ icon and message; a
  failing module never stops the run. Run end → toast "Run finished · 9 modules · 2 errors ·
  58 entities" with "View errors".
* Cancel: `Esc` while the run button has focus, or "Stop" in StatusBar (confirmation not
  required; partial results kept and logged).
* Screen readers: a polite live region announces a summary at most every 5 s
  ("12 new entities, 1 error"), never each row.

### 3.4 Graph exploration & pivot
Wireframe: `wireframes/04-graph.md`.
* Canvas: Cytoscape.js, background `--color-graph-canvas`. Node = 32 px circle filled with
  the entity colour (`--color-entity-<type>`), entity icon centred in `--color-text-inverse`
  (contrast ≥ 4.5:1, verified), label below (12 px, node-label colour, max 28 chars with
  middle ellipsis). Analyst-created nodes: second outer ring 2 px `--color-trust-analyst`.
* Edges: 1.5 px `--color-graph-edge`, small arrow; relation label (`resolves_to`…) shown on
  hover/selection only, humanised ("resolves to").
* Selection: 3 px accent ring + 4 px offset; neighbours stay at 100 %, others fade to 35 %.
  Multi-select with Shift-click / Shift+arrows / lasso (Shift-drag).
* GraphToolbar (top-left, floating, elevation 2): Fit (`F`), Zoom ± (`+`/`-`), Re-layout
  (`L`), Filter by type (legend toggles), Search in graph (`Ctrl+F`), Hide selected (`H`,
  hides only; never deletes data), Show hidden.
* **Legend** (bottom-left, collapsible): entity type icon + colour + name + count; clicking
  toggles visibility. This is also the colour key, so colour is never the only signal.
* **Pivot** — right-click a node / `P` / Inspector "Pivot…" button opens the **PivotMenu**:
  same module list UI as §3.2 for that entity type, passive pre-checked, with LevelBadges.
  Confirm → `POST …/pivot`. Pivot never runs on single click or double click.
  Double-click = open Inspector.
* **Inspector** (right dock tab): header (icon, type, value in mono, copy button, trust badge
  "Untrusted · collected" or "Analyst"), sections: Attributes table · Sources (modules,
  first/last seen) · Evidence (hash list → Evidence page) · Relations (grouped by kind,
  each row selects the neighbour) · Notes (add note → `add_note`, audited).
* Large graphs: > 1 500 visible nodes → banner suggests filtering; labels hidden below
  zoom 0.6; animation disabled > 500 nodes.
* Table view is always available and equivalent (sortable, filterable, keyboard-friendly);
  it is the screen-reader path to graph data.

### 3.5 Evidence & timeline
Wireframe: `wireframes/06-evidence-timeline.md`.
* **Evidence table**: SHA-256 (mono, first 12 + "…" + last 4, full on hover/copy), module,
  source URL (plain text, external-link action), content type, size, retrieved (ISO 8601,
  local/UTC toggle), linked entities (chips). Row click → detail pane: full hash, "Verify"
  (backend recomputes and shows ✓ match / ✗ mismatch), "Save copy…" (download is always an
  attachment; never rendered inline), linked entities.
* **Timeline**: vertical list grouped by run → module events → evidence, newest first,
  filters by actor (`gui`, `cli`, `ai:*`, `mcp:*`), level and module.
* **Audit integrity banner** on top: ✓ "Audit log intact · 1 204 entries · hash chain
  verified" (success-subtle) or ✗ "Audit log chain broken at entry 873" (danger-subtle, with
  "Export audit for review"). From `Case.verify_audit()` via the API (⑤/⑫ to expose).
  AI-originated actions show the actor badge (`AI · Claude`, `MCP · codex`).

### 3.6 AI panel & approval cards — see §6.

### 3.7 Report export
Wireframe: `wireframes/08-report.md`. Dialog: format (HTML · Markdown · JSON radio),
sections (summary, entities by type, graph image, evidence list with hashes, timeline, audit
excerpt), "Include analyst notes" toggle, **"Redact personal data in preview"** toggle (masks
emails/phones in the on-screen preview only — the export is exact; label says so).
Export → `POST …/report` → success state shows path, file size, SHA-256 of the report, and
"Open folder". Reports open in Firefox only after the external-open confirmation.

### 3.8 Settings & security status
Wireframe: `wireframes/07-settings.md`.
* **Security status** (`GET /api/system`): list of StatusRows, each = icon + label + state
  word + detail + "How to fix" link: Firewall (nftables) · No listening services · AppArmor ·
  Network mode · VM guest integration off · Disk/case encryption (if available) · Updates &
  vulnerability scan (last run, findings by severity) · Audit integrity of current case.
  State words: **OK / Attention / Problem / Unknown** with success/warning/danger/muted
  icons (shape differs: ✓, !, ✕, ?). Summary at the top drives the TopBar shield.
* **Network**: segmented control Direct | Tor | Tor-strict + live status ("Tor connected ·
  exit verified 14:02") + explanation of who sees what. Switching shows a confirmation
  listing running jobs that will be interrupted.
* **AI providers**: one card per provider: Enabled toggle, model (free text/select from
  config), key state ("Key stored in keyring" / "No key") — the key itself is **never**
  displayed after saving; "Replace key…" opens a password field. "Test connection" button.
  Per-case "Allow external LLM" lives in the case settings, defaults off, and the AI panel
  shows it (§6.1). Below it "AI may open web pages" (`ai_web`), also off by default.

## 4. Component inventory (for ⑫)

| Component | Notes / states |
|---|---|
| AppShell, TopBar, NavRail, StatusBar, RightDock (tabs) | §2.1; dock remembers width per user |
| CaseSwitcher | menu + search; "New case…" last item |
| OmniInput + TypeChip + SuggestionPanel | §3.2; states: idle, detecting (spinner in chip), detected, ambiguous, error |
| ModuleRow | checkbox, name, description, LevelBadge, availability; disabled-with-reason |
| **LevelBadge** | icon (`branding/levels/*.svg`) + word (PASSIVE/DIRECT/ACTIVE · 수동/직접/능동) on `--color-level-*-subtle`, text `--color-level-*`; never colour-only |
| EntityIcon, EntityChip | icon + type colour + value (mono for technical types) |
| TrustBadge | "Untrusted" (muted, dotted outline) / "Analyst" (accent outline) |
| GraphCanvas, GraphToolbar, Legend, PivotMenu | §3.4 |
| ResultsStream (virtualised) | §3.3 |
| Inspector + AttrsTable + RelationsList + Notes | §3.4 |
| HashText / MonoValue | middle ellipsis, copy button, `font-feature-settings: var(--font-feature-mono)` |
| EvidenceTable, EvidenceDetail, VerifyHashButton | §3.5 |
| Timeline, AuditIntegrityBanner, ActorBadge | §3.5 |
| AIPanel, ProviderSelect, ExternalLLMNotice, MessageList, ToolCallCard, **ApprovalCard**, ApprovalQueue, Composer | §6 |
| ReportDialog | §3.7 |
| SettingsNav, StatusRow, NetworkModeSwitch, ProviderCard, KeyField | §3.8 |
| Dialog, ConfirmDialog, **ExternalLinkDialog**, Toast, Tooltip, Menu, Tabs, SegmentedControl, Checkbox, Radio card, Switch, TextField, Button (primary/secondary/ghost/danger) | base kit |
| EmptyState, ErrorState, Skeleton, InlineError, ProgressBar | §7 |
| ShortcutSheet (`?`) | §9 |

Buttons: primary = accent bg + `--color-accent-contrast` label; secondary = surface-3 bg +
border-default; ghost = text only; danger = `--color-status-danger-solid` + white label.
Exactly **one** primary button per view region.

## 5. Visual rules (summary of tokens)
Background `canvas`; page sections `surface-1`; cards/popovers `surface-2`; menus/hover
`surface-3`; 1 px `border-subtle` dividers, `border-default` around cards,
`border-strong` around inputs (3:1, WCAG 1.4.11). Radius: inputs/buttons `md` 6 px, cards
`lg` 10 px, dialogs `xl` 14 px, badges `pill`. Elevation only for floating layers. Typography
14/20 base; page title 20/28 semibold; section 16/24 semibold; captions 12/16. Technical values
(domains, IPs, hashes, IDs) in mono.

## 6. AI panel and approval cards

Wireframe: `wireframes/05-ai-approval.md`.

### 6.0 Claude Code or Codex beside the case (1.1.0, `gui/src/components/Assistant.jsx`)
* A card at the top of the panel: [Open Claude Code] [Open Codex]. It needs no provider and no API key, so it is also there when none is set up.
* First start in a case: one question in the card, not a dialog. It names the program and the company that gets what is read, and says
  that the AI can open web pages too. [Allow with web pages and open] / [Allow, but no web pages] / [Cancel]. Nothing is changed before that.
* The program opens as a terminal at the right edge of the window (500 px, can be dragged) and the dock closes. Its header, made by the shell, names
  program and case. When it ends, the pane stays with "… has ended." (after an error: that the reason is below) and [Start again].
* The open pane belongs to another case than the page: the card says so, and that opening it again ends that conversation.
* "Tor": the card says that the company sees the real IP address. "Tor only": a warning instead of the buttons. No terminal in this window: the command to copy.
* In the chat of Studio, when the AI wants a page and the case does not allow it: a card with the question and [Allow]; then "Ask it to go on".

### 6.1 Panel
* Header: ProviderSelect (Claude / OpenAI / Grok / Local) · model name (muted) · menu.
* **ExternalLLMNotice** (always visible under the header when the provider is external):
  - case allows external LLM → info-subtle strip "Case data is sent to Anthropic (Claude) for
    this chat. [Case settings]"
  - case does not → the composer is disabled with "This case does not allow external AI.
    Use a local model or change the case setting." (Local is always allowed.)
* Messages: user right-aligned (surface-3), assistant left (no bubble, text-primary).
  Collected data quoted by the assistant is rendered in a **DataQuote** block (inset bg, mono,
  label "Collected data — untrusted") — never as Markdown links or images; assistant Markdown
  is limited to paragraphs, lists, code, bold/italic; links render as plain text with an
  "Open…" action (§8.3).
* **ToolCallCard** (collapsed by default): tool name, arguments (mono), level badge, status
  (running/done/denied/error), result summary ("14 entities added"). Passive tool calls run
  without approval per policy but are always shown and audited.

### 6.2 ApprovalCard (for `approval_required` / `GET /api/approvals?case=`)

```
┌───────────────────────────────────────────────────────────────┐
│ [ACTIVE]   Approval needed                           2 min ago │
│ Claude (ai:anthropic) asks to run:                             │
│   Port scan — infra.portscan (nmap, top 100 TCP ports)         │
│ Target   203.0.113.7                       ✓ in case scope     │
│ Network  Direct — the target sees your public IP               │
│ Why (from the AI, unverified):                                 │
│   “Check which services are exposed on the mail server.”       │
│ ───────────────────────────────────────────────────────────── │
│ ☐ I am authorised to test this target          (ACTIVE only)   │
│                         [ Deny  (Esc) ]   [ Approve… ]          │
└───────────────────────────────────────────────────────────────┘
```

Content (every field mandatory, from the approval record):
1. **Level** — LevelBadge (DIRECT or ACTIVE) as the first element; left border 3 px in the
   level colour.
2. **Who asks** — actor in words + raw id (`ai:anthropic`, `mcp:claude-code`).
3. **What** — human tool/module name + raw tool id and arguments (expand "Details" shows
   the exact JSON, mono).
4. **Target** — entity value in mono with type icon; **scope check** result from the
   backend: "✓ in case scope" or "✕ not in case scope" (then Approve is disabled with
   "Add it to the case scope first").
5. **Network consequence** — current mode and what the target/third parties can see.
6. **Why** — the agent's reason, visually quoted and labelled "from the AI, unverified".

Interaction rules (security-critical):
* **Deny is the default.** On appearance, focus goes to **Deny** (only when the user is not
  typing in the composer; otherwise focus is not stolen and the card announces itself via
  the live region and the TopBar ⚑ counter). `Esc` = Deny. `Enter` activates the focused
  button only.
* **Approve requires an explicit activation of the Approve button itself**: mouse click, or
  Tab to it then Space/Enter. No global shortcut, no "approve all", no default-button
  behaviour, never auto-focused.
* **Arm delay**: Approve is disabled for 1.5 s after the card appears or its content
  changes (prevents click-through and key-repeat accidents); the button shows a subtle
  progress fill (static under reduced motion).
* **ACTIVE** additionally needs the "I am authorised to test this target" checkbox.
* "Approve…" then opens nothing further in Studio (the click is the confirmation); ⑪/⑫ may
  additionally require the native GTK confirmation described in `ai-gateway.md` — if so the
  card shows "Confirm in the system dialog…" until it resolves.
* Resolution → `POST /api/approvals/{id}/approve|deny` (actor `gui`). The card collapses to a
  one-line receipt: "Approved by you · 14:02 · run r_7f3a" / "Denied · 14:02". Both audited.
* Multiple pending approvals: **ApprovalQueue** shows them oldest first, one expanded at a
  time, with "1 of 3". TopBar ⚑ counter shows the pending count on every page; clicking it
  opens the AI tab at the queue. Approvals from another client (e.g. Claude Code over MCP)
  appear the same way (polled `GET /api/approvals?case=` every 5 s or pushed).
* The AI cannot resolve approvals; nothing in assistant output can render a button.

## 7. Empty, loading and error states

| Place | Empty | Loading | Error |
|---|---|---|---|
| Cases | Mark illustration (logo-render) + "No investigations yet" + [New case] + "Tip: paste a domain, IP, username… in the search bar" | 3 skeleton cards | "Could not read ~/cases (permission denied)" + Retry + path shown |
| Omni input | placeholder "Domain, IP, email, @username, phone, hash…" | spinner in TypeChip | InlineError "Detection failed — try choosing a type" (type menu opens) |
| Suggestions | "No modules for this type yet — try catalog tools" | 4 skeleton rows | "Module list unavailable" + Retry |
| Graph | "Run something to see the graph" with an arrow to the input; dotted placeholder graph | skeleton nodes fade-in (static under reduced motion) | ErrorState with run id + "Open timeline" |
| Results stream | — | progress bar + "Waiting for first result…" after 3 s | per-module error rows (§3.3) |
| Inspector | "Select a node to see its details" | skeleton lines | "Entity not found (it may have been merged)" |
| Evidence | "No evidence stored yet. Modules save raw responses here with their SHA-256." | skeleton table | "Evidence file missing on disk" (danger) + hash |
| Timeline | "Nothing has happened in this case yet" | skeleton | "Audit chain broken" banner (§3.5) |
| AI panel | Provider not configured → "Set up an AI provider in Settings" + button; no external allowed → notice (§6.1) | streaming caret; tool card "running" | "Provider error 401 — check the key in Settings" (no key echoed) |
| Approvals | "No pending approvals" | — | "Could not load approvals — risky actions stay blocked" (fails closed) |
| Report | — | "Building report…" with step names | "Report failed: <message>" + "Copy details" |
| Security status | — | skeleton rows | "Could not run self-test (osint doctor)" → status Unknown, shield shows "?" |

Rules: errors say what happened + what the user can do; never show stack traces (details
behind "Copy details"); API 401/403 → full-page "Session expired — restart Studio".

## 8. Accessibility & safety details

### 8.1 Keyboard & focus
* Focus order: TopBar (case → input → network → security → approvals → AI) → NavRail →
  main → right dock → StatusBar. Skip link "Skip to main content" as first tab stop.
* Visible focus ring everywhere: 2 px `--color-focus-ring`, 2 px offset (tokens.css sets
  `:focus-visible`). Never remove outlines.
* Dialogs trap focus and return it to the invoker; `Esc` closes (= Deny/Cancel).
* Graph keyboard model: `Tab` enters the canvas; arrow keys move to the nearest neighbour in
  that direction; `Enter` opens Inspector; `P` pivot menu; `Space` toggles selection.

### 8.2 Motion, colour, text
* `prefers-reduced-motion: reduce` (or Settings → Reduce motion): tokens drop to 0 ms,
  graph layout applied instantly, no pulsing "new" rings (static "new" badge), no animated
  progress stripes. Studio setting overrides system both ways.
* Colour is never the only signal: entity type = icon + colour + label; levels = icon +
  word + colour; status = shape (✓ ! ✕ ?) + word + colour; selection = ring + dimming.
* Contrast: every text/background pair in tokens passes WCAG AA (see `README.md`). Text
  zoom to 200 % must reflow without horizontal scrolling except graph/table bodies.
* Minimum font size 11 px (captions only); body 14 px.

### 8.3 Untrusted data
* Render with React text nodes only (no `dangerouslySetInnerHTML`), as required by the
  contract. Long values: middle ellipsis, full value in Inspector.
* URLs/emails from collected data are **not** live links. "Open in browser…" → 
  **ExternalLinkDialog**: shows the full URL (mono, wrapped), host highlighted, punycode form
  for IDNs, network mode in effect, buttons [Cancel] (default) [Open in Firefox].
* IDN domains display both forms: `пример.com` + `xn--e1afmkfd.com`; mixed-script labels
  get a warning chip "Mixed scripts — possible look-alike".
* Control/bidi characters (U+202E etc.) are shown as visible escapes (`⟨U+202E⟩`).
* Images from evidence are shown only as downscaled thumbnails produced by the backend
  (never hot-linked); EXIF available in the Inspector.

## 9. Keyboard shortcuts

| Keys | Action |
|---|---|
| `/` or `Ctrl+K` | focus Omni input (Ctrl+K also lists commands when input is empty) |
| `Ctrl+Enter` | run with the checked modules |
| `Esc` | close popover/dialog · Deny focused approval · stop focus trap |
| `Alt+1 … Alt+9` | the menu from top to bottom: Start · Cases · Investigate · Guides · Tools · Evidence · Timeline · Report · Settings |
| `Ctrl+J` | toggle AI panel · `Ctrl+I` toggle Inspector |
| `Ctrl+Shift+A` | jump to the approval queue (focuses **Deny** of the first card) |
| `F` / `+` / `-` / `L` / `H` | graph: fit · zoom in · zoom out · re-layout · hide selected |
| `P` | pivot menu for the selected entity |
| `Ctrl+F` | find in graph/table · `Ctrl+C` on a selected entity copies its value |
| `?` | shortcut sheet |

There is intentionally **no shortcut that approves anything** and no shortcut that starts a
direct/active run without showing the module list first.

## 10. Copy: Korean / English

* UI ships in English and Korean (`ko`). Strings live in locale files; no concatenation of
  translated fragments (Korean word order differs) — use ICU message format with plurals.
* Korean: 해요체 for explanations ("이 작업은 대상 서버에 직접 요청을 보내요."), noun form for
  buttons/menu items ("실행", "승인", "거부", "내보내기"). `word-break: keep-all`, line-height
  1.6 (tokens.css). Do not uppercase Korean; LevelBadge shows Korean words in normal case.
* Dates: ISO 8601 (`2026-12-09 14:02:31`), timezone always shown (`KST`/`UTC`), UTC toggle
  in StatusBar. Numbers use locale grouping in prose, never in technical values.

| Key | English | 한국어 |
|---|---|---|
| level.passive | PASSIVE — third-party sources only; the target never sees you | 수동 — 제3자 소스만 사용해요. 대상은 알 수 없어요 |
| level.direct | DIRECT — normal requests to the target (like a browser visit) | 직접 — 대상에 일반 요청을 보내요 (브라우저 방문과 비슷) |
| level.active | ACTIVE — scanning or brute force; needs scope and approval | 능동 — 스캔·대입 시도. 범위 지정과 승인이 필요해요 |
| run.button | Run passive · {n} modules | 수동 실행 · 모듈 {n}개 |
| approval.title | Approval needed | 승인 필요 |
| approval.deny | Deny | 거부 |
| approval.approve | Approve… | 승인… |
| approval.why | Why (from the AI, unverified) | 이유 (AI 제공, 검증되지 않음) |
| approval.authorised | I am authorised to test this target | 이 대상을 테스트할 권한이 있어요 |
| untrusted | Collected data — untrusted | 수집된 데이터 — 신뢰하지 않음 |
| net.direct | Direct — sources see your public IP | 직접 연결 — 소스가 내 공인 IP를 볼 수 있어요 |
| net.tor | Tor — investigation traffic goes through Tor | Tor — 조사 트래픽을 Tor로 보내요 |
| net.torstrict | Tor-strict — all traffic through Tor, everything else blocked | Tor 엄격 — 모든 트래픽을 Tor로, 나머지는 차단해요 |
| ext.llm.off | This case does not allow external AI. | 이 케이스는 외부 AI 사용이 꺼져 있어요. |
| audit.ok | Audit log intact · {n} entries | 감사 기록 정상 · 항목 {n}개 |

## 11. Open items for other roles
* ⑤/⑫: expose `verify_audit()` and the approval's scope-check result in the API payloads
  used by §3.5 and §6.2 (not in `studio-api.md` yet → ① contract change).
* ⑫: Cytoscape layout choice (built-in `cose` with fixed seed is enough for v0.1; any extra
  layout package is a new dependency → CVE check).
* ③: wallpaper/xfconf, GTK theme colours aligned to tokens (`README.md` → "For role ③").
