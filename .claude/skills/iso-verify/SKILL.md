---
name: iso-verify
description: "Verify an OSINT OS ISO end to end with the verify/ pipeline (static checks, BIOS and UEFI menus, QEMU boot with self-test, serial assertions) and write an evidence-backed report. Use for every ISO build, RC, or change under os/."
---
# ISO verification (role ⑬)

## 1. Get the ISO and prove its identity
- Built locally: `out*/osint-os-*.iso`. From the shared folder: join the parts as in
  `/mnt/project-files/osint-os/iso/README.md` into a scratch dir (not the repo), then
  `sha256sum -c` against the shipped `.sha256`. A hash mismatch stops everything.

## 2. Run
```
verify/static-iso-check.sh ISO --out /tmp/verify/static        # fast, no boot
verify/run-all.sh ISO --name <RC>-osint-os-<ver>-amd64         # full suite, writes verify/reports/<name>/
```
- No KVM means QEMU TCG: allow `--timeout 1800`; timings are then N/A for guideline §10 budgets.
- `--expect-app no` only for test ISOs built without the payload, and say so in the report.
- Reuse a finished boot with `--reuse-boot DIR` instead of booting twice.

## 3. Read the evidence, not the summary
- Open `menu-bios.png`, `menu-uefi.png`, `boot-final.png` and describe what is on screen.
- `serial-check.txt`: every WARN needs one line of explanation.
- Compare `static-setuid.txt` with `verify/expectations/setuid-baseline.txt` and listening
  sockets with the "no new listeners" rule. Anything new is a FAIL for the owning role.

## 4. Rules
- Never edit `verify/expectations/*` to make a run pass. A genuine expectation change goes in its
  own commit with the reason, and needs ⑩ and ⑰ notes (docs/verification-process.md §1.3).
- Every PASS needs a file in the report directory. Unjudgeable → `N/A (reason)`.
- Regressions: list as `F<n> | symptom | evidence file | suspected owner (role #)`.
