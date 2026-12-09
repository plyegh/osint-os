# 02 — Cases dashboard

```
┌─TopBar────────────────────────────────────────────────────────────────────────────────┐
│ (mark) [No case ▾]  [ Domain, IP, email, @username, phone, hash…   / ]  [● Direct] [◆ OK] [⚑ 0] [AI] │
├────┬──────────────────────────────────────────────────────────────────────────────────┤
│ ▣  │ Cases                                                     [ + New case ]          │
│ ◎  │ ┌ search cases… ┐   Sort: Last activity ▾                                         │
│ ▤  │ ┌──────────────────────────┐ ┌──────────────────────────┐ ┌───────────────────┐   │
│ ≡  │ │ acme-2026                 │ │ phishing-kit-17          │ │ example-com-…     │   │
│ ▧  │ │ Vendor due diligence      │ │ Lookalike domains        │ │                   │   │
│ ⚙  │ │ 143 entities · 2 runs     │ │ 58 entities · 5 runs     │ │ 0 entities        │   │
│    │ │ scope: 2 · ext. AI: off   │ │ scope: 0 · ext. AI: on   │ │ scope: 0          │   │
│    │ │ updated 14:02 KST         │ │ updated yesterday        │ │ created today     │   │
│    │ └──────────────────────────┘ └──────────────────────────┘ └───────────────────┘   │
├────┴──────────────────────────────────────────────────────────────────────────────────┤
│ Idle · level ≤ PASSIVE · Tor: off · KST                                                  │
└────────────────────────────────────────────────────────────────────────────────────────┘
```
New case dialog: Name (validated `^[a-z0-9][a-z0-9._-]{0,63}$`, live hint), Description,
Scope (chips: domains / CIDRs, explanation "Only in-scope targets can be scanned"),
"Allow external AI for this case" switch (default off) with one-line consequence.
Empty state: logo-render-512 at 160 px, "No investigations yet", [New case].
