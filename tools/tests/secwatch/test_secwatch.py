"""Offline tests for the weekly security watch (fixtures only, no network)."""
from __future__ import annotations

import gzip
import json
import zlib

import pytest

from osint_os import cli
from osint_os import secwatch as sw

FEED = "\n".join([
    "VERSION 1",
    "CVE-2026-0001,,heap overflow in libfoo",
    "CVE-2026-0002,,info leak in bar",
    "TEMP-0000001-ABCDEF,,temporary id",
    "CVE-2026-0003,,unfixed issue in libfoo",
    "",
    "libfoo,0,SHRF,1.2-3,",
    "bar,1,BL F,2.0-1,1.9-1+deb13u1",
    "libfoo,2,SM  ,1.0-1,",
    "libfoo,3,SM  ,,",
    "garbage line",
    "",
    "libfoo,libfoo1 libfoo-dev",
    "",
])

STATUS = """Package: libfoo1
Status: install ok installed
Source: libfoo (1.2-1)
Version: 1.2-1+b1

Package: bar
Status: install ok installed
Version: 1.9-1+deb13u1

Package: removed
Status: deinstall ok config-files
Version: 0.1
"""


def test_version_cmp():
    c = sw.version_cmp
    assert c("1.0", "1.0") == 0
    assert c("1.0~rc1", "1.0") == -1
    assert c("1:0.1", "2.0") == 1
    assert c("1.2-1", "1.2-3") == -1
    assert c("1.2-10", "1.2-9") == 1
    assert c("1.2a", "1.2") == 1
    assert c("1.2+b1", "1.2") == 1
    assert c("2.54.4-1", "2.54.10-1") == -1
    assert c("1.0-1~bpo", "1.0-1") == -1


def test_parse_feed_and_match():
    feed = list(sw.parse_debsecan(FEED))
    assert [e.cve for e in feed] == ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]  # TEMP id skipped
    assert feed[0].remote is True and feed[0].urgency == "high" and feed[0].fixed == "1.2-3"
    assert feed[2].fixed == ""
    inst = sw.parse_dpkg_status(STATUS)
    assert set(inst) == {"libfoo1", "bar"} and inst["libfoo1"].source_version == "1.2-1"
    found = {f.cve: f for f in sw.match(feed, inst, {"libfoo1": "1.2-3"})}
    assert set(found) == {"CVE-2026-0001", "CVE-2026-0003"}  # bar is already fixed (other version)
    assert found["CVE-2026-0001"].action == "update now"
    assert found["CVE-2026-0001"].packages == ["libfoo1"]
    assert found["CVE-2026-0003"].action == "no fix yet"
    found2 = sw.match(feed, inst, {})
    assert {f.action for f in found2} == {"awaiting Kali", "no fix yet"}


def test_feed_format_checked():
    with pytest.raises(ValueError):
        list(sw.parse_debsecan("<html>proxy error</html>"))


def test_inflate_limits(monkeypatch):
    raw = zlib.compress(b"a" * 1000)
    assert sw._inflate(raw) == b"a" * 1000
    assert sw._inflate(gzip.compress(b"xyz"), gz=True) == b"xyz"
    monkeypatch.setattr(sw, "MAX_INFLATED", 100)
    with pytest.raises(ValueError):
        sw._inflate(raw)


def test_kev_epss_cve_record():
    kev = sw.parse_kev(json.dumps({"vulnerabilities": [
        {"cveID": "CVE-2026-0001", "dateAdded": "2026-12-01", "knownRansomwareCampaignUse": "Known",
         "cwes": ["CWE-787"], "vulnerabilityName": "libfoo overflow"},
        {"cveID": "not-a-cve"}]}).encode())
    assert list(kev) == ["CVE-2026-0001"] and kev["CVE-2026-0001"]["ransomware"]
    epss = sw.parse_epss_csv(b"#model_version:v2025\ncve,epss,percentile\nCVE-2026-0001,0.42,0.99\n"
                             b"CVE-2026-0003,bad,0.1\n")
    assert epss == {"CVE-2026-0001": 0.42}
    rec = sw.parse_cve_record(json.dumps({"containers": {
        "cna": {"metrics": [{"cvssV3_1": {"baseScore": 7.5, "vectorString": "AV:N"}}],
                "problemTypes": [{"descriptions": [{"cweId": "CWE-787"}, {"cweId": "evil;rm"}]}]},
        "adp": [{"metrics": [{"cvssV3_1": {"baseScore": 9.8, "vectorString": "AV:N/AC:L"}}]}]}}).encode())
    assert rec == {"cvss": 9.8, "vector": "AV:N/AC:L", "cwes": ["CWE-787"]}


def test_priorities_and_report(tmp_path, monkeypatch, capsys):
    feed = list(sw.parse_debsecan(FEED))
    fs = sw.match(feed, sw.parse_dpkg_status(STATUS), {"libfoo1": "1.2-3"})
    for f in fs:
        if f.cve == "CVE-2026-0001":
            f.kev = {"ransomware": True, "cwes": ["CWE-787"]}
    f3 = next(f for f in fs if f.cve == "CVE-2026-0003")
    f3.description = "\x1b[31mevil\x1b[0m"
    rep = sw.build_report(fs, [], ["note"])
    assert [f["priority"] for f in rep["findings"]] == ["P1", "P4"]
    txt = sw.render_text(rep, show_all=True)
    assert "P1 CVE-2026-0001" in txt and "KEV ransomware" in txt and "osint update" in txt
    assert "\x1b" not in txt
    (tmp_path / "report.json").write_text(json.dumps(rep))
    monkeypatch.setattr(sw, "DEFAULT_OUT", tmp_path)
    monkeypatch.setattr(sw.load_report, "__defaults__", (tmp_path,))
    assert cli.main(["security"]) == 0
    assert "CVE-2026-0001" in capsys.readouterr().out


def test_cli_without_report(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sw.load_report, "__defaults__", (tmp_path,))
    assert cli.main(["security"]) == 1
    assert "osint-secwatch.service" in capsys.readouterr().out


def test_pinned_python_and_osv(tmp_path):
    (tmp_path / "osint-os.txt").write_text("httpx==0.28.1 \\\n    --hash=sha256:ab\n# c\n")
    pins = sw.pinned_python(tmp_path)
    assert pins == {("httpx", "0.28.1"): ["osint-os"]}
    out = sw.osv_findings(pins, {"results": [{"vulns": [{"id": "GHSA-xxxx"}]}]})
    assert out == [{"id": "GHSA-xxxx", "package": "httpx", "version": "0.28.1", "environments": ["osint-os"]}]


def test_run_offline(tmp_path, monkeypatch):
    status = tmp_path / "status"
    status.write_text(STATUS)
    lists = tmp_path / "lists"
    lists.mkdir()
    (lists / "kali_Packages").write_text(
        "Package: libfoo1\nVersion: 1.2-3\n\nPackage: libfoo1\nVersion: 1.2-2\n")
    monkeypatch.setattr(sw, "DPKG_STATUS", status)
    monkeypatch.setattr(sw, "APT_LISTS", lists)
    monkeypatch.setattr(sw, "LOCK_DIR", tmp_path / "nolocks")

    def fake_fetch(url, limit=0, data=None, timeout=0):
        if url == sw.DEBSECAN_URL:
            return zlib.compress(FEED.encode())
        raise OSError("offline")
    monkeypatch.setattr(sw, "fetch", fake_fetch)
    out = tmp_path / "state"
    rep = sw.run(out, enrich=True, osv=True)
    assert rep["total"] == 2 and any("KEV unavailable" in n for n in rep["notes"])
    assert (out / "report.txt").read_text().startswith("OSINT OS security watch")
    rep2 = sw.run(out, enrich=False)
    assert rep2["new_since_last"] == []


def test_epss_api_fallback(monkeypatch):
    calls = []

    def fake_fetch(url, limit=0, data=None, timeout=0):
        calls.append(url)
        if url == sw.EPSS_URL:
            raise OSError("blocked")
        rows = [{"cve": "CVE-2026-0001", "epss": "0.5"}, {"cve": "x", "epss": "1"}]
        return json.dumps({"data": rows}).encode()
    monkeypatch.setattr(sw, "fetch", fake_fetch)
    monkeypatch.setattr(sw.time, "sleep", lambda s: None)
    cves = [f"CVE-2026-{i:04d}" for i in range(150)]
    # privacy (HARDENING #42): without the opt-in the CVE ids are never sent to the FIRST API
    with pytest.raises(OSError):
        sw.epss_scores(cves)
    assert calls == [sw.EPSS_URL]
    calls.clear()
    assert sw.epss_scores(cves, api=True) == {"CVE-2026-0001": 0.5}
    assert len(calls) == 3 and calls[1].count(",") == 99


def test_brief(tmp_path, monkeypatch, capsys):
    assert sw.brief({"counts": {"P4": {"no fix yet": 3}}}) == ""
    msg = sw.brief({"counts": {"P1": {"update now": 1}, "P2": {"awaiting Kali": 2}}})
    assert msg.startswith("1 actively exploited and 2 likely") and "1 can be fixed now" in msg
    monkeypatch.setattr(sw.load_report, "__defaults__", (tmp_path,))
    assert cli.main(["security", "--brief"]) == 0 and capsys.readouterr().out == ""


def test_failure_status(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sw, "NET_MODE_FILE", tmp_path / "not-our-os" / "net-mode")
    def boom(url, limit=0, data=None, timeout=0):
        raise OSError("certificate verify failed \x1b[31m")
    monkeypatch.setattr(sw, "fetch", boom)
    monkeypatch.setattr(sw, "DPKG_STATUS", tmp_path / "missing")
    assert sw.main(["--out", str(tmp_path)]) == 1
    assert "Error" in sw.load_status(tmp_path)["error"]
    monkeypatch.setattr(sw.load_report, "__defaults__", (tmp_path,))
    monkeypatch.setattr(sw.load_status, "__defaults__", (tmp_path,))
    assert cli.main(["security"]) == 1
    out = capsys.readouterr().out
    assert "last security check" in out and "\x1b" not in out


def test_cve_regex_fullmatch():
    """Review L-5: `$` also matches before a trailing newline; ids must match completely."""
    assert sw._CVE_RE.fullmatch("CVE-2026-0001")
    assert not sw._CVE_RE.fullmatch("CVE-2026-0001\n")
    kev = sw.parse_kev(json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-0001\n"},
                                                       {"cveID": "CVE-2026-0002"}]}).encode())
    assert list(kev) == ["CVE-2026-0002"]


def _offline(monkeypatch, tmp_path, calls):
    status = tmp_path / "status"
    status.write_text(STATUS)
    monkeypatch.setattr(sw, "DPKG_STATUS", status)
    monkeypatch.setattr(sw, "APT_LISTS", tmp_path / "nolists")
    monkeypatch.setattr(sw, "LOCK_DIR", tmp_path / "nolocks")
    monkeypatch.setattr(sw, "NET_MODE_FILE", tmp_path / "net-mode")
    (tmp_path / "net-mode").write_text("direct\n")
    monkeypatch.setattr(sw.time, "sleep", lambda s: None)

    def fake_fetch(url, limit=0, data=None, timeout=0):
        calls.append(url)
        if url == sw.DEBSECAN_URL:
            return zlib.compress(FEED.encode())
        if url == sw.KEV_URL:
            return json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}).encode()
        raise OSError("offline")
    monkeypatch.setattr(sw, "fetch", fake_fetch)


def test_privacy_defaults_no_per_cve_requests(tmp_path, monkeypatch, capsys):
    """HARDENING #42: by default no request carries this machine's CVE ids."""
    calls: list[str] = []
    _offline(monkeypatch, tmp_path, calls)
    assert sw.main(["--out", str(tmp_path / "o")]) == 0
    assert not any(u.startswith((sw.CVE_API, sw.EPSS_API)) for u in calls)
    rep = json.loads((tmp_path / "o" / "report.json").read_text())
    assert any("--epss-api" in n for n in rep["notes"])
    calls.clear()
    assert sw.main(["--out", str(tmp_path / "o"), "--enrich", "--epss-api"]) == 0
    assert any(u.startswith(sw.CVE_API) for u in calls) and any(u.startswith(sw.EPSS_API) for u in calls)
    calls.clear()
    assert sw.main(["--out", str(tmp_path / "o"), "--enrich", "--no-enrich"]) == 0   # compat: wins
    assert not any(u.startswith(sw.CVE_API) for u in calls)


def test_generic_user_agent(monkeypatch):
    seen = {}

    class R:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n):
            return b"x"

    def fake_urlopen(req, timeout=0):
        seen["ua"] = req.get_header("User-agent")
        return R()
    monkeypatch.setattr(sw.urllib.request, "urlopen", fake_urlopen)
    assert sw.fetch("https://example.invalid/") == b"x"
    assert seen["ua"] == "secwatch/1.0"


@pytest.mark.parametrize("mode", ["tor", "tor-strict"])
def test_skipped_in_tor_mode(tmp_path, monkeypatch, capsys, mode):
    calls: list[str] = []
    _offline(monkeypatch, tmp_path, calls)
    (tmp_path / "net-mode").write_text(mode + "\n")
    out = tmp_path / "o"
    assert sw.main(["--out", str(out)]) == 0
    assert calls == [] and not (out / "report.json").exists()
    st = sw.load_status(out)
    assert st["note"] == "skipped: Tor mode" and st["error"] == ""
    assert sw.main(["--out", str(out), "--force"]) == 0
    assert calls and (out / "report.json").exists()
