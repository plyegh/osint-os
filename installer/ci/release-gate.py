#!/usr/bin/env python3
"""OSINT OS release vulnerability gate (role 9; policy: docs/security/release-gate.md).

  release-gate.py GRYPE.json KALI_AVAILABLE.txt OUT_GATE.txt

GRYPE.json         grype -o json of the image SBOM (ignore rules of installer/ci/grype.yaml
                   already applied by grype)
KALI_AVAILABLE.txt "package version" per line: the newest version of every binary package in
                   the Kali rolling archive at build time (from `apt-cache dumpavail`)

Only Critical/High findings that have a fixed version somewhere are considered. Each is:
  BLOCK  known exploited (CISA KEV)                        - any component, always
  BLOCK  deb package and Kali already ships a newer version - the image is stale: rebuild
  BLOCK  python / npm / binary component that OSINT OS pins itself (under /opt/osint-os,
         /usr/share/osint-os, /usr/lib/osint-os)          - bump the lock
  WAIT   deb package, fix only in Debian (sid) so far      - "awaiting Kali", rebuild when it lands
  WAIT   component embedded in a Kali package (Go module, bundled library) - same
Writes the report to OUT_GATE.txt and exits 1 when anything is BLOCK, else 0.
No network, no shell; dpkg --compare-versions is run with an argument list.
"""
import collections
import json
import subprocess  # nosec B404 - only dpkg --compare-versions, fixed argv
import sys

OURS = ("/opt/osint-os", "/usr/share/osint-os", "/usr/lib/osint-os")
SEV = ("Critical", "High")


def dpkg_gt(a, b):
    """True if Debian version a > b."""
    r = subprocess.run(["dpkg", "--compare-versions", a, "gt", b], check=False)  # nosec B603 B607
    return r.returncode == 0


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


def main(argv):
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 64
    with open(argv[1], encoding="utf-8") as f:
        data = json.load(f)
    avail = load_available(argv[2])
    rows = collections.defaultdict(set)  # (verdict, reason) -> {line}
    for m in (data.get("matches") or []):
        v = (m.get("vulnerability") or {})
        if v.get("severity") not in SEV or (v.get("fix") or {}).get("state") != "fixed":
            continue
        art = (m.get("artifact") or {})
        name, ver, typ = (str(art.get("name") or "?"), str(art.get("version") or "?"),
                          str(art.get("type") or "?"))
        fixed = ",".join(str(x) for x in ((v.get("fix") or {}).get("versions") or [])) or "?"
        locs = locations(art)
        where = locs[0] if locs else ""
        line = f"{v.get('id', '?'):22} {str(v.get('severity')):8} {typ:10} {name} {ver} -> {fixed}  {where}"
        if is_kev(v, (m.get("relatedVulnerabilities") or [])):
            rows[("BLOCK", "known exploited (CISA KEV)")].add(line)
        elif typ == "deb":
            k = avail.get(name)
            if k and dpkg_gt(k, ver):
                rows[("BLOCK", "Kali ships a newer version: rebuild")].add(line + f"  [kali {k}]")
            else:
                rows[("WAIT", "deb: fix not in Kali rolling yet")].add(line)
        elif any(p.startswith(OURS) for p in locs):
            rows[("BLOCK", "component pinned by OSINT OS: bump the lock")].add(line)
        else:
            rows[("WAIT", "embedded in a Kali package: awaiting a Kali rebuild")].add(line)
    nblock = sum(len(s) for (verdict, _), s in rows.items() if verdict == "BLOCK")
    with open(argv[3], "w", encoding="utf-8") as out:
        out.write("OSINT OS release gate (docs/security/release-gate.md)\n")
        out.write(f"BLOCK: {nblock}  WAIT: {sum(len(s) for (vd, _), s in rows.items() if vd == 'WAIT')}\n")
        for (verdict, reason) in sorted(rows, key=lambda k: (k[0] != "BLOCK", k[1])):
            out.write(f"\n## {verdict}: {reason} ({len(rows[(verdict, reason)])})\n")
            for line in sorted(rows[(verdict, reason)]):
                out.write(line + "\n")
    return 1 if nblock else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
