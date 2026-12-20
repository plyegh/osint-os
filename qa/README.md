# qa/ — independent verification outputs

Process: [`docs/verification-process.md`](../docs/verification-process.md). Run it with the
`release-gate` skill. Nothing here is executed by the OS build.

| Path | Owner | Content |
|---|---|---|
| `release/<RC>/signoff.md` | ⑰ release manager | GO/NO-GO matrix from `release/TEMPLATE.md` |
| `redteam/<RC>/report.md`, `redteam/payloads/` | ⑮ red team | adversarial scenarios and inert text payloads |
| `supply-chain/<RC>/report.md` | ⑯ supply-chain auditor | pins, hashes, SBOM diff, CVE/KEV/EPSS |
| `handoff/<date>-<topic>.md` | ⑰ (any role may add) | session handoff notes (`session-handoff` skill) |

Boot/ISO evidence stays in `verify/reports/` (⑬); code-review findings and the dependency ledger
stay in `docs/security/` (⑩).
