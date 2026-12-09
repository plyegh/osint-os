# 05 — AI panel with approval queue

```
┌ AI ───────────────────────────── Claude ▾  claude-model-id  ⋯ ┐
│ ⓘ Case data is sent to Anthropic (Claude). [Case settings]    │
│───────────────────────────────────────────────────────────────│
│                      Map the infrastructure behind example.com │ (user)
│ I ran passive DNS and certificate searches.                    │
│ ┌ ToolCall run_passive · PASSIVE · done · 14 entities ▸ ┐      │
│ ┌ Collected data — untrusted ───────────────────────────┐      │
│ │ mail.example.com → 203.0.113.7                         │      │
│ └────────────────────────────────────────────────────────┘     │
│ ┏━ 1 of 2 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓      │
│ ┃ [ACTIVE] Approval needed                      2 min ago ┃      │
│ ┃ Claude (ai:anthropic) asks to run:                      ┃      │
│ ┃   Port scan — infra.portscan (top 100 TCP)  Details ▸   ┃      │
│ ┃ Target  203.0.113.7               ✓ in case scope       ┃      │
│ ┃ Network Direct — the target sees your public IP         ┃      │
│ ┃ Why (from the AI, unverified):                          ┃      │
│ ┃   “Check which services are exposed.”                   ┃      │
│ ┃ [ ] I am authorised to test this target                 ┃      │
│ ┃              [ Deny (Esc) ]  [ Approve… ] (armed 1.5 s) ┃      │
│ ┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛      │
│───────────────────────────────────────────────────────────────│
│ [ Ask about this case…                             ] [Send ⏎] │
└───────────────────────────────────────────────────────────────┘
```
Card left border 3 px in the level colour. Initial focus: Deny. Approve: explicit click /
Tab+Space only, disabled until armed and (ACTIVE) the checkbox is ticked. Resolved cards
collapse to a receipt line.
