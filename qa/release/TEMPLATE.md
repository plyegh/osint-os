# Release sign-off — `<RC>`

| | |
|---|---|
| Repo commit | `<sha>` |
| ISO | `<file>` — SHA-256 `<hash>` (or "no ISO in this RC") |
| Previous RC | `<name>` |
| Date (UTC) | `<YYYY-MM-DD HH:MM>` |

## Gates

| Gate | Verifier | Report | Verdict | Blocking items |
|---|---|---|---|---|
| G1 code | ⑩ security-reviewer | `docs/security/review-<RC>.md` | GO / NO-GO / missing | |
| G2 supply chain | ⑯ supply-chain-auditor | `qa/supply-chain/<RC>/report.md` | | |
| G3 OS boot | ⑬ os-verification | `verify/reports/<name>/report.md` | | |
| G4 adversarial | ⑮ red-team | `qa/redteam/<RC>/report.md` | | |

## Hard stops (any "yes" = NO-GO)

| Check | yes/no | Evidence |
|---|---|---|
| Fixable Critical/High CVE without approved, unexpired exception | | |
| New listening service in the image | | |
| Red-team BYPASS | | |
| `verify/expectations/` changed without separate ⑩ and ⑰ notes | | |
| A verifier reviewed its own change | | |
| Expired exception in `docs/security/exceptions.md` | | |

## Exceptions in force (human-approved only)

| ID | Expiry | Approved by |
|---|---|---|

## Decision

RELEASE-GATE: <GO | NO-GO (reasons)>

Handoff: `qa/handoff/<date>-<RC>-release-gate.md`
