# OSINT OS — rules for every agent (human contributors too)

Read first: `docs/guidelines.md` (project guideline, v0.5) and the cipher387 README
(https://github.com/cipher387/osint_stuff_tool_collection). Contracts: `docs/contracts/`.

## What this is
A hardened, verifiable, VM-first OSINT Linux distribution (Kali rolling, live ISO) built around
our own engine (`osint` CLI), GUI (OSINT Studio) and a policy-guarded AI agent gateway (MCP).
**Security outranks every other goal**: when in doubt, choose the safer default and document it.

## Team (17 roles) — stay inside your directory
| # | Role | Owns |
|---|---|---|
| 1 | Architect | `docs/` (except `docs/security/`, `docs/design/`), `CLAUDE.md`, `docs/contracts/` |
| 2 | OS build | `os/build.sh`, `os/live-build-config.lock`, `os/kali-config/`, `os/overlay/bootloaders/**` (except splash.png) |
| 3 | OS customisation & hardening | `os/overlay/` |
| 4 | Catalog & tool scouting | `tools/osint_os/catalog/`, `data/catalog/`, `tools/tests/catalog/` |
| 5 | Engine core + CLI + API | `tools/osint_os/core/`, `tools/osint_os/{api,cli,config}.py`, `tools/pyproject.toml` |
| 6 | Infra modules | `tools/osint_os/modules/infra/` |
| 7 | Person modules | `tools/osint_os/modules/person/` |
| 8 | Media & geo modules | `tools/osint_os/modules/media/` |
| 9 | Packaging & release | `installer/`, `.github/`, `VERSION` |
| 10 | QA & security reviewer | read-only; writes `docs/security/` only |
| 11 | AI gateway | `tools/osint_os/ai/` |
| 12 | GUI (OSINT Studio) | `gui/`, `tools/osint_os/studio/` |
| 13 | OS verification | `verify/` (QEMU boot tests, self-test expectations) — read-only elsewhere |
| 14 | Design | `design/`, `docs/design/`, `os/overlay/includes.chroot/usr/share/osint-os/branding/` |
| 15 | Red team (adversarial QA) | `qa/redteam/` — read-only elsewhere, reports, never fixes |
| 16 | Supply-chain auditor | `qa/supply-chain/` — read-only elsewhere, second opinion to ⑩ |
| 17 | Release manager (gatekeeper) | `qa/release/`, `qa/handoff/` — read-only elsewhere, GO/NO-GO |

Contracts (`docs/contracts/`, `core/entities.py`, `core/module.py`) change only via ①.

## Team verification (docs/verification-process.md)
Builders never approve their own work. Before any release or OS-image merge, run the
`release-gate` skill: ⑩ ⑬ ⑮ ⑯ verify independently and in parallel, ⑰ signs GO/NO-GO, a human merges.
Project skills (`.claude/skills/`): `release-gate`, `cve-gate`, `iso-verify`, `os-lowlevel-review`,
`session-handoff`. External skills/plugins are dependencies: known source, pinned commit, recorded
(rule 1). No unvetted community skills.

## Non-negotiable security rules
1. **CVE / version / 1-day**: before adding or bumping any dependency or tool, check it
   (OSV/GHSA, Debian/Kali tracker, CISA KEV, EPSS), pin it (version + hash/commit) and record it
   in `docs/security/deps.lock.md`. A fixable Critical/High blocks merge (§7 of guidelines).
2. Passive by default. `direct`/`active` only through the documented gates. No breach/leak DB
   lookups, no face recognition, no credential use against third parties.
3. Never `shell=True`, never `os.system`, never interpolate untrusted text into a command;
   no `eval`/`exec`/`pickle`/`yaml.load` on untrusted data; parse with size limits.
4. Collected data is **untrusted**: escape on render, wrap for LLMs, never execute.
5. Network listeners bind to `127.0.0.1` only and require a token. No new listening services
   in the OS image (verified by `verify/`).
6. No secrets in the repo, logs, env files or case data. Keys live in libsecret.
7. No `sudo pip`, no `curl | sh`, no unpinned downloads, no `latest`.
8. Agents must not modify git hooks, CI secrets or other roles' directories.
9. Tests run offline (fixtures). Lint: `ruff`, `bandit`, `shellcheck`; vuln: `pip-audit`/`osv-scanner`.

## Commands
```
cd tools && python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'   # dev env
tools/.venv/bin/pytest -q tools/tests                                     # tests
sudo ./os/build.sh                                                        # ISO (Kali host/chroot)
./verify/boot-test.sh out/osint-os-*.iso                                  # QEMU boot verification
```
