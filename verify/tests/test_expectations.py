"""Offline tests: what verify/ expects of an image is what os/ builds and the self-test checks.

  python3 -m pytest verify/tests"""
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).parents[2]
CHROOT = REPO / "os/overlay/includes.chroot"
SELFTEST = CHROOT / "usr/lib/osint-os/selftest"
CHECKS = {p.name: p.read_text() for p in sorted((SELFTEST / "checks.d").glob("*.sh"))}
REQUIRED = [ln for ln in (REPO / "verify/expectations/selftest-required.txt").read_text().splitlines()
            if ln and not ln.startswith("#")]


def words(text):
    return text.replace("\\\n", " ").split()


def test_required_ids_are_known():
    """Each required id is written in a check, or put together there from a start and a name."""
    assert len(REQUIRED) == len(set(REQUIRED))
    code = "\n".join(CHECKS.values()) + "".join(
        (SELFTEST / f).read_text() for f in ("tools_sandbox.py", "media_probe.py", "opener_probe.py", "hangul_typing.py"))
    for name in REQUIRED:
        parts = name.split(".")
        heads = [".".join(parts[:n]) for n in range(len(parts), 1, -1)] + [".".join(parts[1:])]
        assert any(re.search(rf"(?<![\w.]){re.escape(h)}(?![\w-])", code) for h in heads), name


def test_setuid_list_is_the_same():
    lines = (REPO / "verify/expectations/setuid-baseline.txt").read_text().splitlines()
    baseline = {ln.split()[0] for ln in lines if ln.startswith("/")}
    allowed = re.search(r"^allowed=\((.*?)\)", CHECKS["52-rights.sh"], re.DOTALL | re.MULTILINE)
    assert set(words(allowed[1])) == baseline


def test_kernel_command_line_is_the_same():
    build = (REPO / "os/build.sh").read_text()
    lists = re.findall(r"params=\((.*?)\)\n", CHECKS["15-kernel.sh"], re.DOTALL)
    for name, checked in zip(("HARDEN", "HARDEN_ARM64"), lists, strict=True):
        built = re.search(rf'^{name}="(.*)"$', build, re.MULTILINE)[1].split()
        assert sorted(built) == sorted(w.strip('"') for w in words(checked)), name


def test_modules_and_sysctls_are_the_same():
    conf = (CHROOT / "etc/modprobe.d/osint-blacklist.conf").read_text()
    blocked = {m.replace("-", "_") for m in re.findall(r"^install (\S+) /bin/false$", conf, re.MULTILINE)}
    mods = re.search(r"^mods=\((.*?)\)", CHECKS["45-modules.sh"], re.DOTALL | re.MULTILINE)
    assert set(words(mods[1])) == blocked
    conf = (CHROOT / "etc/sysctl.d/90-osint-hardening.conf").read_text()
    keys = {k for k in re.findall(r"^-?([a-z][\w.*]+)\s*=", conf, re.MULTILINE) if "*" not in k}
    assert set(re.findall(r"^\t'\??([a-z][\w.]+)=", CHECKS["10-sysctl.sh"], re.MULTILINE)) == keys


def test_languages_are_the_same():
    packages = (REPO / "os/kali-config/variant-osint/package-lists/osint.list.chroot").read_text()
    packs = {p.replace("-", "_") for p in re.findall(r"^tesseract-ocr-(\S+)", packages, re.MULTILINE)} - {"eng", "osd"}
    loop = re.search(r"^for l in (.*); do$", CHECKS["90-osint.sh"], re.MULTILINE)[1].split()
    assert set(loop) - {"eng"} == packs
    assert "cym" not in packs


def test_removed_packages_are_not_asked_for():
    gone = re.findall(r"^(?:forbid|image) (\S+)$", (CHROOT / "usr/lib/osint-os/removed-packages.txt").read_text(), re.MULTILINE)
    assert len(gone) == len(set(gone))
    for f in (REPO / "os/kali-config").glob("**/*.list.chroot"):
        asked = {ln.split()[0] for ln in f.read_text().splitlines() if ln.strip() and not ln.startswith("#")}
        assert not asked & set(gone), f.name


@pytest.mark.parametrize("missing", ["", "osint.media.codes"])
def test_serial_check_wants_every_required_id(tmp_path, missing):
    rows = [f"PASS {i} ok" for i in REQUIRED if i != missing]
    log = tmp_path / "serial.log"
    log.write_text("\n".join(["Started lightdm.service", *rows, f"OSINT-SELFTEST: PASS {len(rows)}/{len(rows)}", ""]))
    res = subprocess.run([sys.executable, str(REPO / "verify/checks/check-serial.py"), str(log)],
                         capture_output=True, text=True, timeout=60, check=False)
    failed = [ln for ln in res.stdout.splitlines() if ln.startswith("FAIL") and "osint.media.codes" in ln]
    assert bool(failed) == bool(missing), res.stdout[-2000:]


def test_media_probe_leaves_the_settings_alone(tmp_path):
    """`osint case new` selects the case it makes: the boot self-test must not do that to the person's settings."""
    home, seen, fake = tmp_path / "home", tmp_path / "seen", tmp_path / "osint"
    home.mkdir()
    fake.write_text(f"""#!/bin/sh
c="${{XDG_CONFIG_HOME:-$HOME/.config}}/osint-os"; mkdir -p "$c"; echo selftest > "$c/current-case"
echo "$XDG_CONFIG_HOME|$XDG_STATE_HOME|$OSINT_CASES_DIR" >> {seen}
""")
    fake.chmod(0o755)
    res = subprocess.run([sys.executable, "-I", str(SELFTEST / "media_probe.py"), str(fake), str(SELFTEST / "samples")],
                         env={"HOME": str(home), "PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=60)
    assert res.returncode == 0 and res.stdout.count("osint.media.") == 5, res.stderr
    assert not list(home.iterdir())
    dirs = {d for row in seen.read_text().split() for d in row.split("|")}
    assert len(dirs) == 3 and not any(Path(d).exists() for d in dirs)
