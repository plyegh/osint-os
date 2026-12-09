# 03 — Omni input, detection and module suggestions

```
 [Domain ▾ | example.com                                         ✕ ]   ← TypeChip + value
 ┌───────────────────────────────────────────────────────────────────┐
 │ MODULES for Domain                               9 of 14 selected  │
 │ [x] crt.sh certificates      Certificate transparency   PASSIVE   │
 │ [x] RDAP registration        Registry data               PASSIVE   │
 │ [x] Passive DNS (…)          Historical resolutions      PASSIVE   │
 │ [ ] HTTP fingerprint         Visits the site once        DIRECT    │
 │ [ ] Subdomain brute force    Scans DNS names     ACTIVE (disabled) │
 │     Above this case's limit — change in case settings             │
 │ [ ] subfinder                needs subfinder   Install…  PASSIVE   │
 │ ─────────────────────────────────────────────────────────────────  │
 │ CATALOG TOOLS (cipher387)                                          │
 │   DNSDumpster · web · free            Open…                        │
 │   SecurityTrails · web · account      Open…                        │
 │ ─────────────────────────────────────────────────────────────────  │
 │ Level ceiling: PASSIVE (case)       [ Run passive · 9 modules ⌃⏎ ] │
 └───────────────────────────────────────────────────────────────────┘
```
Checking a DIRECT row changes the button to warning style: "Run with direct · 10 modules".
Ambiguous input (`alice`) → chip "Username ▾ · also: Keyword".
