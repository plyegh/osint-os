"""Offline fixture tests for installer/ci/release-gate.py (role 9). Needs dpkg on PATH."""
import importlib.util
import json
import pathlib
import shutil
import subprocess

import pytest

GATE = pathlib.Path(__file__).resolve().parents[1] / "release-gate.py"
pytestmark = pytest.mark.skipif(shutil.which("dpkg") is None, reason="dpkg --compare-versions needed")


def _load():
    spec = importlib.util.spec_from_file_location("release_gate", GATE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


gate = _load()


def match(vid="CVE-2026-0001", sev="High", state="fixed", fixvers=("1.2-1",), name="libfoo",
          ver="1.0-1", typ="deb", path="/var/lib/dpkg/status", kev=False, related=None, cvss=None):
    v = {"id": vid, "severity": sev, "fix": {"state": state, "versions": list(fixvers)}}
    if kev:
        v["knownExploited"] = [{"cve": vid, "vendorProject": "x", "product": "y"}]
    if cvss is not None:
        v["cvss"] = [{"version": "3.1", "metrics": {"baseScore": cvss}}]
    return {"vulnerability": v, "relatedVulnerabilities": related or [],
            "artifact": {"name": name, "version": ver, "type": typ, "locations": [{"path": path}]}}


def run(tmp_path, matches, avail="", ignored=None):
    g = tmp_path / "grype.json"
    data = {"matches": matches}
    if ignored is not None:
        data["ignoredMatches"] = ignored
    g.write_text(json.dumps(data), encoding="utf-8")
    a = tmp_path / "avail.txt"
    a.write_text(avail, encoding="utf-8")
    out = tmp_path / "gate.txt"
    rc = gate.main(["release-gate.py", str(g), str(a), str(out)])
    return rc, out.read_text(encoding="utf-8")


def test_kev_medium_not_fixed_blocks(tmp_path):
    rc, rep = run(tmp_path, [match(sev="Medium", state="not-fixed", fixvers=(), kev=True)])
    assert rc == 1
    assert "BLOCK: known exploited (CISA KEV)" in rep


def test_kev_in_related_unknown_blocks(tmp_path):
    rel = [{"id": "CVE-2026-0001", "severity": "Unknown", "knownExploited": [{"cve": "CVE-2026-0001"}]}]
    rc, rep = run(tmp_path, [match(sev="Unknown", state="wont-fix", related=rel)])
    assert rc == 1 and "known exploited" in rep


def test_kev_in_ignored_matches_blocks(tmp_path):
    rc, rep = run(tmp_path, [], ignored=[match(sev="Low", kev=True)])
    assert rc == 1 and "IGNORED by grype.yaml" in rep


def test_ignored_non_kev_not_gated(tmp_path):
    rc, rep = run(tmp_path, [], avail="libfoo 1.5-1\n", ignored=[match(sev="Critical")])
    assert rc == 0 and "BLOCK: 0  WAIT: 0" in rep


def test_deb_kali_newer_with_fix_blocks(tmp_path):
    rc, rep = run(tmp_path, [match()], avail="libfoo 1.2-1\nlibfoo 1.1-1\n")
    assert rc == 1
    assert "rebuild picks up fix" in rep and "[kali 1.2-1]" in rep


def test_deb_kali_newer_but_not_fixed_version_blocks(tmp_path):
    rc, rep = run(tmp_path, [match(fixvers=("1.3-1",))], avail="libfoo 1.1-1\n")
    assert rc == 1
    assert "Kali newer but not the fixed version" in rep


def test_deb_kali_not_newer_waits(tmp_path):
    rc, rep = run(tmp_path, [match()], avail="libfoo 1.0-1\n")
    assert rc == 0
    assert "WAIT: deb: fix not in Kali rolling yet (1)" in rep


def test_deb_missing_from_kali_is_triage_wait(tmp_path):
    rc, rep = run(tmp_path, [match()], avail="other 9\n")
    assert rc == 0
    assert "WAIT: deb: not in Kali archive (triage) (1)" in rep


def test_own_component_blocks(tmp_path):
    m = match(typ="python", name="requests", ver="2.0", fixvers=("2.1",),
              path="/opt/osint-os/venv/lib/python3.14/site-packages/requests")
    rc, rep = run(tmp_path, [m])
    assert rc == 1 and "component pinned by OSINT OS" in rep


def test_embedded_component_waits(tmp_path):
    m = match(typ="go-module", name="golang.org/x/net", ver="v0.1.0", fixvers=("v0.2.0",),
              path="/usr/bin/sometool")
    rc, rep = run(tmp_path, [m])
    assert rc == 0 and "embedded in a Kali package" in rep


def test_null_fields_tolerated(tmp_path):
    nulls = [
        None,
        {},
        {"vulnerability": None, "artifact": None, "relatedVulnerabilities": None},
        {"vulnerability": {"id": None, "severity": None, "fix": None, "cvss": None},
         "artifact": {"name": None, "version": None, "type": None, "locations": None}},
        {"vulnerability": {"severity": "High", "fix": {"state": "fixed", "versions": None},
                           "cvss": [None, {"metrics": None}, {"metrics": {"baseScore": "n/a"}}]},
         "artifact": {"type": "deb", "locations": [None, {"path": None}]},
         "relatedVulnerabilities": [None, "x"]},
    ]
    rc, rep = run(tmp_path, nulls)
    assert rc == 0
    assert "deb: not in Kali archive (triage)" in rep


def test_null_matches_list(tmp_path):
    g = tmp_path / "g.json"
    g.write_text('{"matches": null, "ignoredMatches": null}', encoding="utf-8")
    a = tmp_path / "a.txt"
    a.write_text("", encoding="utf-8")
    out = tmp_path / "o.txt"
    assert gate.main(["x", str(g), str(a), str(out)]) == 0


def test_related_severity_escalates(tmp_path):
    rel = [{"id": "CVE-2026-0001", "namespace": "nvd:cpe", "severity": "Critical"}]
    rc, rep = run(tmp_path, [match(sev="Unknown", related=rel)], avail="libfoo 1.2-1\n")
    assert rc == 1 and "Critical" in rep


def test_cvss_score_escalates(tmp_path):
    rel = [{"id": "CVE-2026-0001", "severity": "Negligible",
            "cvss": [{"metrics": {"baseScore": 9.8}}]}]
    assert gate.severity({"severity": "Unknown"}, rel) == "Critical"
    assert gate.severity({"severity": "Low", "cvss": [{"metrics": {"baseScore": 7.5}}]}, []) == "High"
    rc, _ = run(tmp_path, [match(sev="Negligible", cvss=7.0)], avail="libfoo 1.2-1\n")
    assert rc == 1


def test_low_without_kev_not_gated(tmp_path):
    rc, rep = run(tmp_path, [match(sev="Low")], avail="libfoo 1.2-1\n")
    assert rc == 0 and "BLOCK: 0  WAIT: 0" in rep


def test_kev_false_positive_exact_version_only(tmp_path, monkeypatch):
    fp = tmp_path / "fp.txt"
    fp.write_text("# c\nCVE-2023-5217 firefox-esr 153.8.0esr-2 2099-01-01 reviewed reason\n"
                  "CVE-2023-0001 libold 1.0-1 2000-01-01 expired\n", encoding="utf-8")
    monkeypatch.setattr(gate, "FP_FILE", fp)
    monkeypatch.setattr(gate.load_false_positives, "__defaults__", (fp, None))
    ok = match(vid="CVE-2023-5217", state="not-fixed", name="firefox-esr", ver="153.8.0esr-2", kev=True)
    rc, txt = run(tmp_path, [ok])
    assert rc == 0 and "KEV false positive" in txt
    other = match(vid="CVE-2023-5217", state="not-fixed", name="firefox-esr", ver="153.9.0esr-1", kev=True)
    expired = match(vid="CVE-2023-0001", state="not-fixed", name="libold", ver="1.0-1", kev=True)
    for m in (other, expired):
        rc, txt = run(tmp_path, [m])
        assert rc == 1 and "BLOCK: known exploited" in txt


def test_kev_false_positive_file_is_strict(tmp_path):
    fp = tmp_path / "fp.txt"
    fp.write_text("CVE-2023-5217 firefox-esr\n", encoding="utf-8")
    with pytest.raises(ValueError):
        gate.load_false_positives(fp)


def test_shipped_false_positive_list_parses():
    assert all(len(k) == 3 for k in gate.load_false_positives())


@pytest.mark.parametrize(("size", "mb", "ok"), [
    (1_463_000_000, "1463.0", True), (1_545_000_000, "1545.0", True),
    (1_545_000_001, "1545.0", False), (1_865_248_768, "1865.2", False)])
def test_iso_size_is_recorded_and_limited(tmp_path, size, mb, ok):
    iso = tmp_path / "osint-os-1.0-amd64.iso"
    with iso.open("wb") as f:
        f.truncate(size)        # sparse
    r = subprocess.run(["bash", str(GATE.with_name("iso-size.sh")), str(iso)], capture_output=True, text=True,
                       check=False)
    assert (r.returncode == 0) is ok
    record = (tmp_path / "osint-os-1.0-amd64.size.txt").read_text()
    assert f"bytes={size}\nmb={mb}\nlimit_mb=1545\n" == record
