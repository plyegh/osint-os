#!/usr/bin/env python3
"""Host-side assertions on a QEMU serial log from verify/boot-test.sh (role 13).

  check-serial.py SERIAL_LOG [--required FILE] [--expect-app yes|no]

Prints one line per check:  PASS|FAIL|WARN|NA|INFO <id> <detail>
and, for evidence, the self-test result lines verbatim (prefixed "  | ").
Exit 0 when no FAIL, 1 otherwise. Reads the log as untrusted data (size-capped, no eval).

Limitation: the shipped cmdline has "quiet", so only kernel messages of level <= 3 (err) reach
the serial console; oops/panic/BUG are KERN_EMERG..ERR and do show, user-space segfault
reports (KERN_INFO) do not. In-guest state (lockdown, AppArmor, nftables) is therefore taken
from the self-test lines, which run-all writes to /dev/ttyS0.
"""
import argparse
import os
import re
import sys

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\r")
# A serial getty may print "<host> login: " on the same line just before the first result.
RESULT = re.compile(r"^(?:\S+ login: )?(PASS|FAIL|WARN|SKIP|INFO) (\S+)(?: (.*))?$")
SUMMARY = re.compile(r"^OSINT-SELFTEST: (PASS|FAIL) (\d+)/(\d+)$")
# App-related self-test ids that are expected to fail on ISOs built without the app payload.
APP_IDS = re.compile(r"^(osint\.cli|osint\.ai.*|app\..*)$")

KERNEL_BAD = [
    ("kernel.panic", re.compile(r"Kernel panic")),
    ("kernel.oops", re.compile(r"\bOops\b|general protection fault|BUG: (?:unable|kernel|soft lockup|scheduling)")),
    ("kernel.call_trace", re.compile(r"Call Trace:")),
    ("user.segfault", re.compile(r"segfault at|traps: .* general protection")),
]
# Checks that cannot run in the live verification boot (no saved disk state, program not started there).
ALLOWED_SKIPS = {"osint.autoupdate_status", "apparmor.firefox", "apparmor.studio", "apparmor.ai_agent"}
CRITICAL_UNITS = ("nftables", "apparmor", "osint-selftest", "osint-net-boot", "osint-net-resume", "systemd-sysctl", "live-config")

out_lines = []
nfail = 0


def r(status, cid, detail=""):
    global nfail
    if status == "FAIL":
        nfail += 1
    out_lines.append(f"{status} {cid} {detail}".rstrip())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("serial")
    ap.add_argument("--required", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                       "..", "expectations", "selftest-required.txt"))
    ap.add_argument("--expect-app", choices=("yes", "no"), default="yes")
    a = ap.parse_args()

    with open(a.serial, "rb") as f:
        raw = f.read(64 * 1024 * 1024)
    text = ANSI.sub("", raw.decode("utf-8", "replace"))
    lines = [ln.strip() for ln in text.split("\n")]

    # --- boot progress -------------------------------------------------------------------
    if any("Linux version" in ln for ln in lines) or any(ln.startswith("[") for ln in lines):
        r("INFO", "boot.serial_lines", f"{len(lines)} lines")
    m = next((ln for ln in lines if re.search(r"Started .*(lightdm|[Dd]isplay [Mm]anager)", ln)), None)
    s = next((ln for ln in lines if re.search(r"Starting .*(lightdm|[Dd]isplay [Mm]anager)", ln)), None)
    if m:
        r("PASS", "boot.display_manager", f"serial: '{m[:120]}'")
    elif s:
        # systemd stops printing unit status once the serial getty owns the console, so the
        # "Started" line can be missing even when the DM runs: the GUI verdict comes from the
        # screenshots (boot-final.png), never from this line alone.
        r("WARN", "boot.display_manager", f"only serial: '{s[:120]}' (no 'Started' line; see screenshots)")
    else:
        r("FAIL", "boot.display_manager", "display manager never started (no lightdm line on the serial console)")
    m = next((ln for ln in lines if re.search(r"Reached target .*Graphical Interface", ln)), None)
    r("PASS" if m else "WARN", "boot.graphical_target", f"serial: '{m[:120]}'" if m else "no 'Reached target Graphical Interface' line")

    # --- kernel / user-space crashes ------------------------------------------------------
    for cid, rx in KERNEL_BAD:
        hits = [ln for ln in lines if rx.search(ln)]
        if hits:
            r("FAIL", cid, f"{len(hits)} line(s), first: '{hits[0][:160]}'")
        else:
            r("PASS", cid, "no match on serial console (quiet: kernel level <= err only)")

    # --- failed units ----------------------------------------------------------------------
    failed = sorted({m.group(1) for ln in lines for m in [re.search(r"FAILED\s*\]\s*Failed to start (.+?)\.?$", ln)] if m})
    crit = [u for u in failed if any(c in u.lower() for c in CRITICAL_UNITS)]
    if crit:
        r("FAIL", "systemd.failed_units", "critical: " + "; ".join(crit))
    elif failed:
        r("WARN", "systemd.failed_units", "; ".join(failed))
    else:
        r("PASS", "systemd.failed_units", "no '[FAILED] Failed to start' lines")

    # --- skipped units (only visible with boot-test.sh --diag: journal on the console) ---------
    for ln in lines:
        m = re.search(r"systemd\[1\]: (\S+\.service) - .*skipped, unmet condition check (\S+)", ln)
        if m and any(c in m.group(1) for c in CRITICAL_UNITS):
            r("FAIL", f"systemd.skipped.{m.group(1)}", f"serial: '{ln[:200]}'")

    # --- self-test -------------------------------------------------------------------------
    summ_idx = [i for i, ln in enumerate(lines) if SUMMARY.match(ln)]
    if not summ_idx:
        r("FAIL", "selftest.summary", "no 'OSINT-SELFTEST: PASS|FAIL n/m' line on the serial log")
        finish()
        return
    end = summ_idx[-1]
    summary = lines[end]
    sm = SUMMARY.match(summary)
    # the block is the run of result lines immediately before the summary
    start = end
    while start > 0 and (RESULT.match(lines[start - 1]) or lines[start - 1].startswith("OSINT-SELFTEST-WARNINGS:")):
        start -= 1
    block = [ln for ln in lines[start:end] if RESULT.match(ln)]
    block = [RESULT.sub(lambda m: m.group(0)[m.start(1) - m.start(0):], ln) for ln in block]
    results = [RESULT.match(ln).groups() for ln in block]
    npass = sum(1 for s, _, _ in results if s == "PASS")
    nf = sum(1 for s, _, _ in results if s == "FAIL")
    nw = sum(1 for s, _, _ in results if s == "WARN")
    nskip = sum(1 for s, _, _ in results if s == "SKIP")
    evidence = [f"  | {ln}" for ln in lines[start:end + 1]]

    consistent = int(sm.group(2)) == npass and int(sm.group(3)) == npass + nf
    r("PASS" if consistent else "FAIL", "selftest.consistent",
      f"summary {sm.group(2)}/{sm.group(3)} vs {npass} PASS + {nf} FAIL lines ({nw} WARN, {nskip} SKIP)")
    app_only_fails = [(s, i, d) for s, i, d in results if s == "FAIL" and APP_IDS.match(i)]
    other_fails = [(s, i, d) for s, i, d in results if s == "FAIL" and not APP_IDS.match(i)]
    if sm.group(1) == "PASS":
        r("PASS", "selftest.summary", f"serial: '{summary}'")
    elif a.expect_app == "no" and not other_fails and app_only_fails:
        r("NA", "selftest.summary", f"serial: '{summary}' — only app-payload checks failed "
          f"({', '.join(i for _, i, _ in app_only_fails)}), payload not expected in this ISO")
    else:
        r("FAIL", "selftest.summary", f"serial: '{summary}'")
    for s, i, d in results:
        if s == "FAIL":
            if a.expect_app == "no" and APP_IDS.match(i):
                r("NA", f"selftest.{i}", f"(no app payload expected) serial: 'FAIL {i} {d}'")
            else:
                r("FAIL", f"selftest.{i}", f"serial: 'FAIL {i} {d}'")
        elif s == "WARN":
            r("WARN", f"selftest.{i}", f"serial: 'WARN {i} {d}'")
        elif s == "SKIP" and i not in ALLOWED_SKIPS:
            # In a verification boot the self-test runs as root: a check that did not run is a gap.
            r("WARN", f"selftest.{i}", f"not checked, serial: 'SKIP {i} {d}'")

    got = {i: (s, d) for s, i, d in results}
    try:
        with open(a.required, encoding="utf-8") as f:
            req = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
    except OSError as e:
        req = []
        r("FAIL", "selftest.required", f"cannot read {a.required}: {e}")
    for i in req:
        if i not in got:
            r("FAIL", f"required.{i}", "id not reported by the self-test")
        elif got[i][0] in ("WARN", "SKIP", "INFO"):  # a FAIL was already reported above
            r("FAIL", f"required.{i}", f"required PASS, got '{got[i][0]} {i} {got[i][1]}'")
        elif got[i][0] == "FAIL":
            r("FAIL", f"required.{i}", "required PASS, got FAIL (see above)")
        else:
            r("PASS", f"required.{i}", f"serial: 'PASS {i} {got[i][1] or ''}'".rstrip())
    finish(evidence)


def finish(evidence=()):
    for ln in out_lines:
        print(ln)
    if evidence:
        print("SELFTEST-EVIDENCE:")
        for ln in evidence:
            print(ln)
    print(f"SERIAL-CHECK: {'PASS' if nfail == 0 else 'FAIL'} (fail={nfail})")
    sys.exit(0 if nfail == 0 else 1)


if __name__ == "__main__":
    main()
