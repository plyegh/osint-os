"""OSINT OS weekly security watch (``osint-secwatch.timer`` -> ``python -m osint_os.secwatch``).

Builds a prioritised vulnerability report for THIS system from public, official sources, the
same ones Debian / Kali administrators already rely on:

* Debian security tracker, debsecan feed (``/tracker/debsecan/release/1/sid``): every CVE per
  Debian (source) package with the version that fixes it in Debian unstable, its urgency and
  whether it is remotely exploitable.  Matched against the installed packages (dpkg status).
* APT package indices already on the system (``/var/lib/apt/lists``, signature-checked by apt):
  is the fixed version installable from Kali right now?
* CISA Known Exploited Vulnerabilities catalogue (KEV): actively exploited, with CWE ids.
* FIRST EPSS: probability of exploitation in the next 30 days (whole-dataset CSV download, so
  the list of CVEs present on this machine is not sent anywhere). Only with ``--epss-api``
  (opt-in) is the public FIRST API asked for the matched CVE ids when that download fails.
* CVE Program records (cveawg.mitre.org, incl. CISA "Vulnrichment" ADP): CVSS score and CWE for
  the few top-priority CVEs. Opt-in with ``--enrich`` (default off): per-CVE requests would
  reveal which vulnerabilities this machine has (HARDENING #42: the CVE list stays local).
  ``--no-enrich`` is still accepted and wins over ``--enrich``.
* OSV (api.osv.dev): advisories for the hash-locked Python environments of OSINT OS
  (only our public pinned package names + versions are sent; ``--no-osv`` disables it).

Privacy: requests carry the generic User-Agent ``secwatch/1.0``. In Tor / Tor-strict network
mode (``/run/osint-os/net-mode``) the whole run is skipped (exit 0, ``status.json`` note
"skipped: Tor mode") unless ``--force`` is given.

Priorities (first match wins):  P1 known exploited (KEV) | P2 EPSS >= 0.10 or CVSS >= 9.0 |
P3 remote + high urgency or CVSS >= 7.0 | P4 everything else.  Each finding also says what to
do: "update now" (Kali already ships the fixed version -> ``osint update``), "awaiting Kali"
(fixed in Debian only) or "no fix yet".

Untrusted input: everything downloaded is size-capped, parsed as JSON / CSV / the debsecan
text format only, never executed, and sanitised before it is shown on a terminal.  Runs as an
unprivileged systemd DynamicUser; writes report.json + report.txt to the state directory.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import time
import urllib.request
import zlib
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from . import __version__
from .core.confirm import sanitize

DEBSECAN_URL = "https://security-tracker.debian.org/tracker/debsecan/release/1/sid"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_API = "https://api.first.org/data/v1/epss?cve="
CVE_API = "https://cveawg.mitre.org/api/cve/"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"

DPKG_STATUS = Path("/var/lib/dpkg/status")
APT_LISTS = Path("/var/lib/apt/lists")
LOCK_DIR = Path("/usr/share/osint-os/locks")
DEFAULT_OUT = Path("/var/lib/osint-secwatch")

MAX_DOWNLOAD = 64 * 1024 * 1024
MAX_INFLATED = 128 * 1024 * 1024
ENRICH_MAX = 30
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")   # always .fullmatch (no trailing "\n")
UA = "secwatch/1.0"      # generic: no product, version or project URL on the wire
NET_MODE_FILE = Path("/run/osint-os/net-mode")
TOR_MODES = frozenset({"tor", "tor-strict"})


# --------------------------------------------------------------------------- Debian versions
def _order(c: str) -> int:
    if c == "~":
        return -1
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _cmp_part(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        # non-digit run
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return -1 if ac < bc else 1
            if i < len(a) and not a[i].isdigit():
                i += 1
            if j < len(b) and not b[j].isdigit():
                j += 1
        # digit run
        si = i
        while i < len(a) and a[i].isdigit():
            i += 1
        sj = j
        while j < len(b) and b[j].isdigit():
            j += 1
        na, nb = int(a[si:i] or 0), int(b[sj:j] or 0)
        if na != nb:
            return -1 if na < nb else 1
    return 0


def _split(v: str) -> tuple[int, str, str]:
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    if "-" in v:
        up, rev = v.rsplit("-", 1)
    else:
        up, rev = v, "0"
    return epoch, up, rev


def version_cmp(a: str, b: str) -> int:
    """Debian version comparison (deb-version(7)): -1, 0, 1."""
    ea, ua, ra = _split(a)
    eb, ub, rb = _split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _cmp_part(ua, ub) or _cmp_part(ra, rb)


# --------------------------------------------------------------------------- local package data
@dataclass
class Installed:
    name: str
    version: str
    source: str
    source_version: str


def parse_dpkg_status(text: str) -> dict[str, Installed]:
    out: dict[str, Installed] = {}
    for block in text.split("\n\n"):
        f: dict[str, str] = {}
        for line in block.splitlines():
            if line[:1] in (" ", "\t") or ":" not in line:
                continue
            k, v = line.split(":", 1)
            f[k] = v.strip()
        if "Package" not in f or "Version" not in f or not f.get("Status", "").endswith(" installed"):
            continue
        src, src_ver = f["Package"], f["Version"]
        if "Source" in f:
            m = re.match(r"^(\S+)(?:\s+\((\S+)\))?$", f["Source"])
            if m:
                src = m.group(1)
                src_ver = m.group(2) or f["Version"]
        out[f["Package"]] = Installed(f["Package"], f["Version"], src, src_ver)
    return out


def parse_apt_lists(paths: Iterable[Path]) -> dict[str, str]:
    """Newest version of each binary package in the local (apt-verified) indices."""
    best: dict[str, str] = {}
    for p in paths:
        try:
            if p.stat().st_size > 512 * 1024 * 1024:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        name = None
        for line in text.splitlines():
            if line.startswith("Package: "):
                name = line[9:].strip()
            elif line.startswith("Version: ") and name:
                v = line[9:].strip()
                if name not in best or version_cmp(v, best[name]) > 0:
                    best[name] = v
    return best


# --------------------------------------------------------------------------- feeds
def fetch(url: str, limit: int = MAX_DOWNLOAD, data: bytes | None = None, timeout: int = 120) -> bytes:
    headers = {"User-Agent": UA}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)  # noqa: S310 - fixed https URLs
    with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310 - fixed https URLs only
        body = r.read(limit + 1)
    if len(body) > limit:
        raise ValueError(f"{url}: response larger than {limit} bytes")
    return body


def _inflate(raw: bytes, gz: bool = False) -> bytes:
    d = zlib.decompressobj(16 + zlib.MAX_WBITS if gz else zlib.MAX_WBITS)
    out = d.decompress(raw, MAX_INFLATED + 1)
    if len(out) > MAX_INFLATED or d.unconsumed_tail:
        raise ValueError("decompressed feed too large")
    return out


@dataclass
class FeedEntry:
    cve: str
    package: str          # source package (or binary if binary_package)
    binary_package: bool
    urgency: str
    remote: bool | None
    fixed: str            # fixed version in Debian unstable ("" = none yet)
    other_fixed: list[str]
    description: str


def parse_debsecan(text: str) -> Iterator[FeedEntry]:
    lines = text.split("\n")
    if not lines or lines[0] != "VERSION 1":
        raise ValueError("unknown debsecan feed format")
    names: list[tuple[str, str]] = []
    i = 1
    while i < len(lines) and lines[i] != "":
        parts = lines[i].split(",", 2)
        names.append((parts[0], parts[2] if len(parts) > 2 else ""))
        i += 1
    i += 1
    urg = {" ": "", "L": "low", "M": "medium", "H": "high"}
    while i < len(lines) and lines[i] != "":
        parts = lines[i].split(",", 4)
        i += 1
        if len(parts) != 5 or len(parts[2]) < 4 or not parts[1].isdigit():
            continue
        pkg, num, flags, unstable, others = parts
        n = int(num)
        if n >= len(names):
            continue
        cve, desc = names[n]
        if not _CVE_RE.fullmatch(cve):
            continue           # TEMP-/DSA- ids without a CVE
        if flags[3] != "F" and not unstable:
            fixed = ""
        else:
            fixed = unstable
        yield FeedEntry(cve=cve, package=pkg, binary_package=flags[0] == "B",
                        urgency=urg.get(flags[1], ""), remote={"R": True, " ": False}.get(flags[2]),
                        fixed=fixed, other_fixed=[o for o in others.split(" ") if o],
                        description=desc)


def parse_kev(raw: bytes) -> dict[str, dict[str, Any]]:
    data = json.loads(raw)
    out: dict[str, dict[str, Any]] = {}
    for v in data.get("vulnerabilities", []):
        cve = str(v.get("cveID", ""))
        if _CVE_RE.fullmatch(cve):
            out[cve] = {"added": str(v.get("dateAdded", ""))[:10],
                        "name": str(v.get("vulnerabilityName", ""))[:200],
                        "ransomware": str(v.get("knownRansomwareCampaignUse", "")) == "Known",
                        "cwes": [str(c) for c in v.get("cwes", []) if isinstance(c, str)][:5]}
    return out


def parse_epss_csv(raw_csv: bytes) -> dict[str, float]:
    out: dict[str, float] = {}
    text = raw_csv.decode("utf-8", errors="replace")
    rows = (line for line in io.StringIO(text) if not line.startswith("#"))
    for row in csv.DictReader(rows):
        cve = (row.get("cve") or "").strip()
        try:
            if _CVE_RE.fullmatch(cve):
                out[cve] = float(row.get("epss") or 0.0)
        except ValueError:
            continue
    return out


def parse_epss_api(raw: bytes) -> dict[str, float]:
    out: dict[str, float] = {}
    for row in json.loads(raw).get("data", []):
        cve = str(row.get("cve", ""))
        try:
            if _CVE_RE.fullmatch(cve):
                out[cve] = float(row.get("epss") or 0.0)
        except (TypeError, ValueError):
            continue
    return out


def epss_scores(cves: list[str], *, api: bool = False) -> dict[str, float]:
    """Whole-dataset CSV; the per-CVE FIRST API fallback only with ``api=True`` (opt-in)."""
    try:
        return parse_epss_csv(_inflate(fetch(EPSS_URL), gz=True))
    except (OSError, ValueError):
        if not api:
            raise
    out: dict[str, float] = {}
    for i in range(0, min(len(cves), 3000), 100):
        out.update(parse_epss_api(fetch(EPSS_API + ",".join(cves[i:i + 100]), 4 * 1024 * 1024)))
        time.sleep(0.2)
    return out


def parse_cve_record(raw: bytes) -> dict[str, Any]:
    """CVSS base score (highest of CNA / ADP metrics) and CWE ids from a CVE JSON 5 record."""
    rec = json.loads(raw)
    cont = rec.get("containers", {}) if isinstance(rec, dict) else {}
    blocks = [cont.get("cna", {})] + [a for a in cont.get("adp", []) if isinstance(a, dict)]
    score, vector, cwes = None, "", []
    for b in blocks:
        for m in b.get("metrics", []) or []:
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                c = m.get(key) if isinstance(m, dict) else None
                if isinstance(c, dict) and isinstance(c.get("baseScore"), (int, float)):
                    if score is None or c["baseScore"] > score:
                        score, vector = float(c["baseScore"]), str(c.get("vectorString", ""))[:120]
        for pt in b.get("problemTypes", []) or []:
            for d in pt.get("descriptions", []) or []:
                cwe = str(d.get("cweId", "")) if isinstance(d, dict) else ""
                if re.fullmatch(r"CWE-\d{1,5}", cwe) and cwe not in cwes:
                    cwes.append(cwe)
    return {"cvss": score, "vector": vector, "cwes": cwes[:5]}


# --------------------------------------------------------------------------- matching
@dataclass
class Finding:
    cve: str
    packages: list[str]
    installed: str
    fixed: str
    kali_candidate: str
    action: str           # "update now" | "awaiting Kali" | "no fix yet"
    urgency: str
    remote: bool | None
    description: str
    kev: dict[str, Any] | None = None
    epss: float | None = None
    cvss: float | None = None
    cwes: list[str] = field(default_factory=list)
    priority: str = "P4"


def match(feed: Iterable[FeedEntry], installed: dict[str, Installed],
          apt_best: dict[str, str]) -> list[Finding]:
    by_src: dict[str, list[Installed]] = {}
    for p in installed.values():
        by_src.setdefault(p.source, []).append(p)
    found: dict[str, Finding] = {}
    for e in feed:
        if e.binary_package:
            cands = [installed[e.package]] if e.package in installed else []
        else:
            cands = by_src.get(e.package, [])
        for p in cands:
            v = p.version if e.binary_package else p.source_version
            if e.fixed:
                if version_cmp(v, e.fixed) >= 0 or v in e.other_fixed:
                    continue
            elif v in e.other_fixed:
                continue
            key = f"{e.cve}|{e.package}"
            f = found.get(key)
            if f is None:
                cand = apt_best.get(p.name, "")
                # candidate is a binary version; binNMU suffixes (+bN) only ever compare higher
                if e.fixed and cand and version_cmp(cand, e.fixed) >= 0:
                    action = "update now"
                elif e.fixed:
                    action = "awaiting Kali"
                else:
                    action = "no fix yet"
                f = Finding(cve=e.cve, packages=[], installed=v, fixed=e.fixed, kali_candidate=cand,
                            action=action, urgency=e.urgency, remote=e.remote,
                            description=e.description[:300])
                found[key] = f
            if p.name not in f.packages and len(f.packages) < 20:
                f.packages.append(p.name)
    return list(found.values())


def prioritise(f: Finding) -> str:
    if f.kev:
        return "P1"
    if (f.epss or 0) >= 0.10 or (f.cvss or 0) >= 9.0:
        return "P2"
    if (f.remote and f.urgency == "high") or (f.cvss or 0) >= 7.0:
        return "P3"
    return "P4"


# --------------------------------------------------------------------------- OSV (pinned Python)
def pinned_python(lock_dir: Path) -> dict[tuple[str, str], list[str]]:
    pins: dict[tuple[str, str], list[str]] = {}
    for lock in sorted(lock_dir.glob("*.txt")) if lock_dir.is_dir() else []:
        for line in lock.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s\\;]+)", line)
            if m:
                pins.setdefault((m.group(1).lower(), m.group(2)), []).append(lock.stem)
    return pins


def osv_findings(pins: dict[tuple[str, str], list[str]], raw_results: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for (name, ver), res in zip(sorted(pins), raw_results.get("results", []), strict=False):
        for v in (res or {}).get("vulns") or []:
            out.append({"id": str(v.get("id", ""))[:40], "package": name, "version": ver,
                        "environments": pins[(name, ver)]})
    return out


# --------------------------------------------------------------------------- report
def build_report(findings: list[Finding], osv: list[dict[str, Any]], notes: list[str]) -> dict[str, Any]:
    for f in findings:
        f.priority = prioritise(f)
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    act = {"update now": 0, "awaiting Kali": 1, "no fix yet": 2}
    findings.sort(key=lambda f: (order[f.priority], act[f.action], -(f.epss or 0), f.cve))
    counts: dict[str, dict[str, int]] = {}
    for f in findings:
        counts.setdefault(f.priority, {}).setdefault(f.action, 0)
        counts[f.priority][f.action] += 1
    return {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "engine": f"osint-os-secwatch/{__version__}",   # local report only, never sent
            "counts": counts, "total": len(findings), "python": osv, "notes": notes,
            "findings": [asdict(f) for f in findings]}


def render_text(rep: dict[str, Any], limit: int = 25, show_all: bool = False) -> str:
    c = rep.get("counts", {})
    lines = [f"OSINT OS security watch - {rep.get('generated', '?')}",
             f"{rep.get('total', 0)} known vulnerabilities affect installed packages."]
    for p, label in (("P1", "actively exploited (CISA KEV)"),
                     ("P2", "likely exploited (EPSS>=10% / CVSS>=9)"),
                     ("P3", "high: remote + high urgency / CVSS>=7"), ("P4", "other")):
        d = c.get(p, {})
        if d:
            parts = ", ".join(f"{n} {a}" for a, n in sorted(d.items()))
            lines.append(f"  {p} {label}: {parts}")
    now = sum(d.get("update now", 0) for d in c.values())
    if now:
        lines.append(f"-> {now} fixed in Kali already: run `osint update` (sudo apt full-upgrade).")
    shown = 0
    lines.append("")
    for f in rep.get("findings", []):
        if not show_all and (f["priority"] == "P4" or shown >= limit):
            continue
        shown += 1
        extra = []
        if f.get("kev"):
            extra.append("KEV" + (" ransomware" if f["kev"].get("ransomware") else ""))
        if f.get("epss") is not None:
            extra.append(f"EPSS {f['epss']:.2f}")
        if f.get("cvss") is not None:
            extra.append(f"CVSS {f['cvss']:.1f}")
        cwes = f.get("cwes") or (f.get("kev") or {}).get("cwes") or []
        if cwes:
            extra.append("/".join(cwes[:2]))
        pk = ",".join(f["packages"][:3])
        lines.append(sanitize(f"{f['priority']} {f['cve']:16} {pk} {f['installed']} -> "
                              f"{f['fixed'] or '-'} [{f['action']}] {' '.join(extra)}", 300))
    for o in rep.get("python", []):
        envs = ", ".join(o["environments"])
        lines.append(sanitize(f"PY {o['id']} {o['package']}=={o['version']} ({envs})", 300))
    for n in rep.get("notes", []):
        lines.append(sanitize(f"note: {n}", 300))
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- main
def run(out_dir: Path, *, enrich: bool = False, osv: bool = True,
        epss_api: bool = False) -> dict[str, Any]:
    notes: list[str] = []
    installed = parse_dpkg_status(DPKG_STATUS.read_text(encoding="utf-8", errors="replace"))
    apt_best = parse_apt_lists(sorted(APT_LISTS.glob("*_Packages")))
    if not apt_best:
        notes.append("no APT indices: run `sudo apt update` so 'update now' can be detected")
    feed = list(parse_debsecan(_inflate(fetch(DEBSECAN_URL)).decode("utf-8", errors="replace")))
    findings = match(feed, installed, apt_best)
    try:
        kev = parse_kev(fetch(KEV_URL, 32 * 1024 * 1024))
        for f in findings:
            f.kev = kev.get(f.cve)
    except (OSError, ValueError) as e:
        notes.append(f"CISA KEV unavailable ({type(e).__name__})")
    try:
        epss = epss_scores(sorted({f.cve for f in findings}), api=epss_api)
        for f in findings:
            f.epss = epss.get(f.cve)
    except (OSError, ValueError) as e:
        hint = "" if epss_api else "; per-CVE API fallback is off (--epss-api)"
        notes.append(f"EPSS unavailable ({type(e).__name__}{hint})")
    if enrich:
        for f in findings:
            f.priority = prioritise(f)
        top = sorted({f.cve for f in findings if f.priority in ("P1", "P2") or
                      (f.remote and f.urgency == "high")})[:ENRICH_MAX]
        rec: dict[str, dict[str, Any]] = {}
        for cve in top:
            try:
                rec[cve] = parse_cve_record(fetch(CVE_API + cve, 4 * 1024 * 1024, timeout=30))
            except (OSError, ValueError):
                continue
            time.sleep(0.5)
        for f in findings:
            r = rec.get(f.cve)
            if r:
                f.cvss, f.cwes = r["cvss"], r["cwes"]
        if top and not rec:
            notes.append("CVE records (CVSS/CWE) unavailable")
    osv_out: list[dict[str, Any]] = []
    pins = pinned_python(LOCK_DIR)
    if osv and pins:
        q = {"queries": [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v}
                         for n, v in sorted(pins)]}
        try:
            raw = fetch(OSV_BATCH, 32 * 1024 * 1024, json.dumps(q).encode())
            osv_out = osv_findings(pins, json.loads(raw))
        except (OSError, ValueError) as e:
            notes.append(f"OSV unavailable ({type(e).__name__})")
    rep = build_report(findings, osv_out, notes)
    out_dir.mkdir(parents=True, exist_ok=True)
    prev = out_dir / "report.json"
    if prev.is_file():
        try:
            old = {f["cve"] for f in json.loads(prev.read_text(encoding="utf-8")).get("findings", [])}
            rep["new_since_last"] = sorted({f["cve"] for f in rep["findings"]} - old)[:200]
        except (OSError, ValueError):
            pass
    tmp = out_dir / ".report.json.tmp"
    tmp.write_text(json.dumps(rep, ensure_ascii=True, indent=1), encoding="utf-8")
    tmp.replace(prev)
    (out_dir / "report.txt").write_text(render_text(rep), encoding="utf-8")
    return rep


def brief(rep: dict[str, Any]) -> str:
    """One line for the login notification: only P1 (KEV) / P2 (likely exploited) findings."""
    c = rep.get("counts", {})
    p1 = sum(c.get("P1", {}).values())
    p2 = sum(c.get("P2", {}).values())
    now = sum(c.get(p, {}).get("update now", 0) for p in ("P1", "P2"))
    if not p1 and not p2:
        return ""
    msg = f"{p1} actively exploited and {p2} likely exploited vulnerabilities affect this system."
    if now:
        msg += f" {now} can be fixed now: run `osint update`."
    return msg + " Details: osint security"


def write_status(out_dir: Path, error: str, note: str = "") -> None:
    """Last run outcome (so `osint security` can say why there is no fresh report)."""
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        st = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "error": error}
        if note:
            st["note"] = note
        (out_dir / "status.json").write_text(json.dumps(st), encoding="utf-8")
    except OSError:
        pass


def load_status(out_dir: Path = DEFAULT_OUT) -> dict[str, str]:
    p = out_dir / "status.json"
    try:
        if p.is_file() and p.stat().st_size < 64 * 1024:
            d = json.loads(p.read_text(encoding="utf-8"))
            return {"time": str(d.get("time", "")), "error": str(d.get("error", "")),
                    "note": str(d.get("note", ""))}
    except (OSError, ValueError):
        pass
    return {}


def load_report(out_dir: Path = DEFAULT_OUT) -> dict[str, Any] | None:
    p = out_dir / "report.json"
    if not p.is_file() or p.stat().st_size > 64 * 1024 * 1024:
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def tor_mode(mode_file: Path | None = None) -> bool:
    from .config import read_net_mode
    return read_net_mode(mode_file or NET_MODE_FILE) in TOR_MODES


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="osint-secwatch", description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--enrich", action="store_true",
                    help="fetch per-CVE records (CVSS/CWE) from cveawg.mitre.org (reveals CVE ids)")
    ap.add_argument("--no-enrich", action="store_true", help="never fetch CVE records (default; wins)")
    ap.add_argument("--epss-api", action="store_true",
                    help="if the EPSS CSV fails, ask the FIRST API for the matched CVE ids")
    ap.add_argument("--no-osv", action="store_true", help="do not query OSV for the Python environments")
    ap.add_argument("--force", action="store_true", help="run even in Tor / Tor-strict network mode")
    a = ap.parse_args(argv)
    if not a.force and tor_mode():
        print("osint-secwatch: skipped: Tor mode (use --force to run anyway)", file=sys.stderr)
        write_status(a.out, "", note="skipped: Tor mode")
        return 0
    try:
        rep = run(a.out, enrich=a.enrich and not a.no_enrich, osv=not a.no_osv, epss_api=a.epss_api)
    except (OSError, ValueError) as e:
        msg = f"{type(e).__name__}: {sanitize(str(e), 300)}"
        print(f"osint-secwatch: failed: {msg}", file=sys.stderr)
        write_status(a.out, msg)
        return 1
    write_status(a.out, "")
    sys.stdout.write(render_text(rep, limit=15))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
