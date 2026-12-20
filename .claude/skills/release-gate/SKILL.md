---
name: release-gate
description: "Run the OSINT OS team verification for a release candidate - dispatch independent verifier agents (security-reviewer, os-verification, red-team, supply-chain-auditor) in parallel, then have release-manager write the GO/NO-GO sign-off. Use before any release, RC, or merge of OS/image changes."
---
# Release gate (team verification)

Process: `docs/verification-process.md`. Output: `qa/release/<RC>/signoff.md`.

## 0. Fix the target
- RC name (e.g. `rc3`), repo commit (`git rev-parse HEAD`), and the ISO SHA-256 if an ISO exists.
- Previous RC name, for diffs.
- Write these three facts at the top of every verifier prompt. Nothing else from earlier reviews.

## 1. Dispatch verifiers in parallel (one message, four Agent calls)
Give each the target facts and its own scope only. **Never paste another verifier's conclusion**
(independent opinions; no anchoring).

| Agent (`subagent_type`) | Gate | Ask for |
|---|---|---|
| `security-reviewer` | G1 | two-stage review of the diff since the previous RC; lint/test results; findings file:line + severity |
| `supply-chain-auditor` | G2 | `qa/supply-chain/<RC>/report.md` following the `cve-gate` skill |
| `os-verification` | G3 | `verify/run-all.sh` on the ISO following the `iso-verify` skill (or static-only if no KVM/time; mark boot N/A, not PASS) |
| `red-team` | G4 | `qa/redteam/<RC>/report.md`, all scenarios in its agent file, offline only |

If no ISO is available, G3 is **NO-GO (missing evidence)** unless the RC changes no file under
`os/`, `installer/` or `verify/`; say which.

## 2. Collect
When all four return, check each claimed report file exists and names the RC commit/ISO hash.
A verifier that edited files outside its own directory, or reviewed its own change, voids its gate.

## 3. Gatekeeper
Dispatch `release-manager` with: the target facts and the **paths** of the four reports (not their
contents). It writes `qa/release/<RC>/signoff.md` from `qa/release/TEMPLATE.md` and a handoff note.

## 4. Fix loop
For each NO-GO finding, the *owning* role fixes it in its own directory (see CLAUDE.md team table),
then re-run only the gates whose evidence the fix touches. Never edit an expectation or a test to
turn a FAIL into a PASS. After three loops on the same finding, stop and ask the human.

## 5. Report to the human
One paragraph: GO/NO-GO, the blocking items with owners, and links to the sign-off and reports.
Exceptions need a human approver; list proposed ones, never approve them.
