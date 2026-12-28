"""os/ahead-of-kali.lock and hook 0400: security fixes from Debian that Kali does not have yet."""
import os
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
HOOK = REPO / "os/overlay/hooks/0400-osint-ahead-of-kali.hook.chroot"
LINES = [ln.split() for ln in (REPO / "os/ahead-of-kali.lock").read_text().splitlines()
         if ln and not ln.startswith("#")]


def test_every_line_is_pinned_and_comes_from_debian_itself():
    for arch, package, version, sha, url in LINES:
        assert arch in ("amd64", "arm64")
        assert re.fullmatch(r"[a-z0-9][a-z0-9.+-]+", package)
        assert re.fullmatch(r"[0-9][0-9A-Za-z.+~:-]*", version) and "kali" not in version
        assert re.fullmatch(r"[0-9a-f]{64}", sha)
        assert re.fullmatch(r"https://snapshot\.debian\.org/file/[0-9a-f]{40}", url)
    both = {(p, v) for a, p, v, _, _ in LINES if a == "amd64"}
    assert both == {(p, v) for a, p, v, _, _ in LINES if a == "arm64"}, "the two images would differ"
    assert len({(a, p) for a, p, *_ in LINES}) == len(LINES)


def test_every_line_is_written_down():
    text = (REPO / "docs/security/deps.lock.md").read_text()
    for _, package, version, sha, _ in LINES:
        assert package in text and version in text and sha[:16] in text


def run(tmp_path, have, after="2.0-1"):
    """The hook with stand-ins for dpkg; have: installed version, after: the one that dpkg -i leaves."""
    files, b = tmp_path / "ahead", tmp_path / "bin"
    files.mkdir()
    b.mkdir()
    (files / "firefox-esr.deb").write_text("x")
    (tmp_path / "version").write_text(have)
    stub = {
        "dpkg-deb": '[ "$3" = Package ] && echo firefox-esr || echo 2.0-1',
        "dpkg-query": f'v="$(cat {tmp_path}/version)"; [ -n "$v" ] || exit 1\n'
                      'case "$3" in *Status*) echo "install ok installed $v" ;; *) echo "$v" ;; esac',
        "dpkg": f'if [ "$1" = -i ]; then echo "$2" >> {tmp_path}/installed\n'
                f'echo {after} > {tmp_path}/version\n'
                'else [ "$(printf "%s\\n" "$2" "$4" | sort -V | tail -n 1)" = "$2" ]; fi',
    }
    for name, code in stub.items():
        (b / name).write_text("#!/bin/bash\n" + code + "\n")
        (b / name).chmod(0o755)
    script = tmp_path / "hook"
    script.write_text(HOOK.read_text().replace("D=/root/ahead-of-kali", f"D={files}"))
    r = subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=30,
                       env={**os.environ, "PATH": f"{b}:{os.environ['PATH']}"})
    return r, (tmp_path / "installed").exists(), files.exists()


def test_the_fix_goes_in_and_its_file_goes_away(tmp_path):
    r, installed, left = run(tmp_path, "1.0-1")
    assert r.returncode == 0, r.stderr
    assert installed and not left


def test_what_kali_has_already_stays(tmp_path):
    for i, have in enumerate(("2.0-1", "2.1-1")):
        d = tmp_path / str(i)
        d.mkdir()
        r, installed, left = run(d, have)
        assert r.returncode == 0, r.stderr
        assert not installed and not left and "take 2.0-1 out" in r.stdout


def test_a_failed_change_or_a_missing_package_stops_the_build(tmp_path):
    for i, (have, after) in enumerate((("1.0-1", "1.0-1"), ("", "2.0-1"))):
        d = tmp_path / str(i)
        d.mkdir()
        assert run(d, have, after)[0].returncode != 0
