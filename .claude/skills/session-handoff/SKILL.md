---
name: session-handoff
description: "Write a handoff / session-closeout note so the next Claude session or agent can continue OSINT OS work without the current context. Use at the end of any multi-step session, after a release gate, or before stopping mid-task."
---
# Session handoff

Write `qa/handoff/<YYYY-MM-DD>-<topic>.md` (kebab-case topic). Keep it under 80 lines.

```
# Handoff: <topic> — <date>
- Branch / commit: <branch> @ <short sha>   RC: <name or none>
## State
<2-4 sentences: what is done and verified, with links to reports>
## Open items
| item | owner role | blocking? | next action |
## Decisions made (and by whom)
- <decision> — <human name or role>, <date>   (only humans approve exceptions)
## Traps
- <environment quirks, flaky checks, things that looked wrong but are fine — with the reason>
## Next session starts with
1. <exact first command or file to read>
```

Rules: facts that the repo already records (code, git history) get a link, not a copy. No secrets,
tokens, personal data or case data. Unverified claims are marked `(unverified)`.
