#!/usr/bin/env python3
"""OSINT OS release vulnerability gate (role 9; policy: docs/security/release-gate.md).

  release-gate.py GRYPE.json KALI_AVAILABLE.txt OUT_GATE.txt

GRYPE.json         grype -o json of the image SBOM. Ignore rules of installer/ci/grype.yaml
                   move matches to "ignoredMatches"; those are still checked for KEV.
KALI_AVAILABLE.txt "package version" per line: the newest version of every binary package in
                   the Kali rolling archive at build time (from `apt-cache dumpavail`)

Every match (including ignored ones) is first checked for CISA KEV:
  BLOCK  known exploited (CISA KEV)                        - any component, severity, fix state
Then only Critical/High (highest of vulnerability, relatedVulnerabilities and CVSS baseScore)
findings with a fixed version are considered. Each is:
  BLOCK  deb package and Kali already ships a newer version - the image is stale: rebuild
         ("rebuild picks up fix" when Kali >= a fixed version, else "Kali newer but not the
         fixed version" - still BLOCK, fail closed)
  WAIT   deb package not in the Kali archive at all        - triage
  BLOCK  python / npm / binary component that OSINT OS pins itself (under /opt/osint-os,
         /usr/share/osint-os, /usr/lib/osint-os)          - bump the lock
  WAIT   deb package, fix only in Debian (sid) so far      - "awaiting Kali", rebuild when it lands
  WAIT   component embedded in a Kali package (Go module, bundled library) - same
A KEV match is downgraded to WAIT only when installer/ci/kev-false-positives.txt lists that exact
CVE, package and version with an expiry date that has not passed (a human-approved, documented
false positive, docs/security/exceptions.md). Any other version, or an expired entry, BLOCKs.
Writes the report to OUT_GATE.txt and exits 1 when anything is BLOCK, else 0.
No network, no shell; dpkg --compare-versions is run with an argument list.
"""
import collections
import datetime
import json
import pathlib
import re
import subprocess  # nosec B404 - only dpkg --compare-versions, fixed argv
import sys

OURS = ("/opt/osint-os", "/usr/share/osint-os", "/usr/lib/osint-os")
SEV = ("Critical", "High")


FP_FILE = pathlib.Path(__file__).with_name("kev-false-positives.txt")
_FP_RE = re.compile(r"^(CVE-\d{4}-\d{4,7}) ([a-z0-9][a-z0-9+.-]*) (\S+) (\d{4}-\d{2}-\d{2}) \S.*$")


def load_false_positives(path=FP_FILE, today=None):
    """{(cve, package, version): expiry} for entries that have not expired."""
    today = today or datetime.datetime.now(datetime.UTC).date()
    out = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _FP_RE.match(line)
        if not m:
            raise ValueError(f"{path.name}: malformed entry: {line[:80]}")
        if datetime.date.fromisoformat(m.group(4)) >= today:
            out[(m.group(1), m.group(2), m.group(3))] = m.group(4)
    return out


def dpkg_cmp(a, op, b):
    """dpkg --compare-versions a op b (op: gt, ge)."""
    r = subprocess.run(["dpkg", "--compare-versions", a, op, b], check=False)  # nosec B603 B607
    return r.returncode == 0


def dpkg_gt(a, b):
    """True if Debian version a > b."""
    return dpkg_cmp(a, "gt", b)


def load_available(path):
    avail = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if len(parts) != 2:
                continue
            name, ver = parts
            if name not in avail or dpkg_gt(ver, avail[name]):
                avail[name] = ver
    return avail


def locations(art):
    return [str(loc.get("path") or "") for loc in (art.get("locations") or []) if isinstance(loc, dict)]


def _has_kev(obj):
    """grype marks CISA KEV entries with a non-empty "knownExploited" list (any nesting)."""
    if isinstance(obj, dict):
        for k, val in obj.items():
            if k.lower() == "knownexploited" and val:
                return True
            if _has_kev(val):
                return True
    elif isinstance(obj, list):
        return any(_has_kev(x) for x in obj)
    return False


def is_kev(vuln, related):
    return _has_kev(vuln) or _has_kev(related)


SEV_RANK = {"unknown": 0, "negligible": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
SEV_NAME = {r: n.capitalize() for n, r in SEV_RANK.items()}


def _cvss_rank(rec):
    """Rank from the highest CVSS baseScore of a grype vulnerability record (>=9 Critical, >=7 High)."""
    best = 0
    for c in (rec.get("cvss") or []):
        if not isinstance(c, dict):
            continue
        try:
            score = float((c.get("metrics") or {}).get("baseScore") or 0)
        except (TypeError, ValueError):
            continue
        if score >= 9.0:
            best = max(best, SEV_RANK["critical"])
        elif score >= 7.0:
            best = max(best, SEV_RANK["high"])
    return best


def severity(vuln, related):
    """Highest severity across the match and its related records (Debian urgency is often Unknown)."""
    best = 0
    for rec in [vuln, *related]:
        if not isinstance(rec, dict):
            continue
        best = max(best, SEV_RANK.get(str(rec.get("severity") or "unknown").lower(), 0), _cvss_rank(rec))
    return SEV_NAME[best]


def fix_info(vuln):
    fix = vuln.get("fix") or {}
    if not isinstance(fix, dict):
        return False, []
    return fix.get("state") == "fixed", [str(x) for x in (fix.get("versions") or []) if x]


def classify(m, avail, ignored=False, fps=None):
    """Return (verdict, reason, line) for a grype match, or None when it is not gated."""
    if not isinstance(m, dict):
        return None
    v = m.get("vulnerability") or {}
    related = [r for r in (m.get("relatedVulnerabilities") or []) if isinstance(r, dict)]
    art = m.get("artifact") or {}
    sev = severity(v, related)
    fixed, fixvers = fix_info(v)
    name, ver, typ = (str(art.get("name") or "?"), str(art.get("version") or "?"),
                      str(art.get("type") or "?"))
    locs = locations(art)
    where = locs[0] if locs else ""
    line = (f"{v.get('id') or '?'!s:22} {sev:8} {typ:10} {name} {ver} -> {','.join(fixvers) or '?'}"
            f"  {where}" + ("  [IGNORED by grype.yaml]" if ignored else ""))
    # KEV first: a known-exploited vulnerability blocks whatever its severity, fix state or
    # ignore rule (docs/guidelines.md 7.5).
    if is_kev(v, related):
        exp = (fps or {}).get((str(v.get("id") or ""), name, ver))
        if exp:
            return ("WAIT", "KEV false positive (reviewed, kev-false-positives.txt)",
                    line + f"  [until {exp}]")
        return "BLOCK", "known exploited (CISA KEV)", line
    if ignored or sev not in SEV or not fixed:
        return None
    if typ == "deb":
        k = avail.get(name)
        if not k:
            return "WAIT", "deb: not in Kali archive (triage)", line
        if dpkg_cmp(k, "gt", ver):
            if fixvers and any(dpkg_cmp(k, "ge", f) for f in fixvers):
                return "BLOCK", "Kali ships a newer version: rebuild picks up fix", line + f"  [kali {k}]"
            # fail closed: we cannot prove the newer Kali version is still vulnerable
            return "BLOCK", "Kali newer but not the fixed version (triage)", line + f"  [kali {k}]"
        return "WAIT", "deb: fix not in Kali rolling yet", line + f"  [kali {k}]"
    if any(p.startswith(OURS) for p in locs):
        return "BLOCK", "component pinned by OSINT OS: bump the lock", line
    return "WAIT", "embedded in a Kali package: awaiting a Kali rebuild", line


def main(argv):
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 64
    with open(argv[1], encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        print("release-gate: grype JSON is not an object", file=sys.stderr)
        return 65
    avail = load_available(argv[2])
    fps = load_false_positives()
    rows = collections.defaultdict(set)  # (verdict, reason) -> {line}
    for key, ignored in (("matches", False), ("ignoredMatches", True)):
        for m in (data.get(key) or []):
            res = classify(m, avail, ignored=ignored, fps=fps)
            if res:
                rows[(res[0], res[1])].add(res[2])
    nblock = sum(len(s) for (verdict, _), s in rows.items() if verdict == "BLOCK")
    with open(argv[3], "w", encoding="utf-8") as out:
        out.write("OSINT OS release gate (docs/security/release-gate.md)\n")
        out.write(f"BLOCK: {nblock}  WAIT: {sum(len(s) for (vd, _), s in rows.items() if vd == 'WAIT')}\n")
        for (verdict, reason) in sorted(rows, key=lambda k: (k[0] != "BLOCK", k[1])):
            out.write(f"\n## {verdict}: {reason} ({len(rows[(verdict, reason)])})\n")
            out.writelines(line + "\n" for line in sorted(rows[(verdict, reason)]))
    return 1 if nblock else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
