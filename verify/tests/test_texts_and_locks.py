"""Offline tests of os/overlay: Korean and English texts, the lock of the root helpers, the user guide.

  python3 -m pytest verify/tests"""
import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(os.environ.get("OSINT_REPO") or Path(__file__).parents[2])
CHROOT = REPO / "os/overlay/includes.chroot"
LIB = CHROOT / "usr/lib/osint-os"


def sh(tmp_path, name, *args, stubs=(), change=(), stdin="", **env):
    """Runs a copy of LIB/name with this repository's lang.sh and stub programs in front of the PATH."""
    b = tmp_path / "bin"
    b.mkdir(exist_ok=True)
    for prog, code in dict(stubs).items():
        (b / prog).write_text("#!/bin/bash\n" + code)
        (b / prog).chmod(0o755)
    text = (LIB / name).read_text().replace("/usr/lib/osint-os/lang.sh", str(LIB / "lang.sh"))
    text = re.sub(r"^PATH=", f"PATH={b}:", text, flags=re.MULTILINE)
    for old, new in change:
        assert old in text, old
        text = text.replace(old, new)
    (tmp_path / name).write_text(text)
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    return subprocess.run([text.splitlines()[0].split()[0][2:], str(tmp_path / name), *args], input=stdin, text=True, timeout=60,
                          capture_output=True, env={"PATH": f"{b}:/usr/bin:/bin", "HOME": str(home), "LANG": "C.UTF-8", **env})


def test_helper_texts_have_both_languages():
    """t always gets two texts; a forgotten one would print an empty line."""
    for name in ("askpass", "menu-action", "osint-update", "secwatch-notify", "set-initial-password"):
        text = (LIB / name).read_text()
        assert "lang.sh" in text and re.search(r"\bt \"[^\"]+\"[ \\\n\t]+\"[^\"]*[가-힣]", text), name


@pytest.mark.parametrize("lang, title", [("ko_KR.UTF-8", "OSINT OS - 관리자 비밀번호"), ("en_US.UTF-8", "OSINT OS - administrator password")])
def test_password_window(tmp_path, lang, title):
    p = sh(tmp_path, "askpass", stubs={"zenity": 'printf "%s\\n" "$@"'}, change=[("/usr/bin/zenity", str(tmp_path / "bin/zenity"))], LANG=lang)
    assert f"--title={title}" in p.stdout.splitlines()


DOCTOR = "printf 'PASS a.b fine\\nFAIL c.d broken thing\\nWARN e.f old\\nSKIP g.h needs root\\nOSINT-SELFTEST: FAIL 1/2\\n'; exit 1"


def test_status_window(tmp_path):
    p = sh(tmp_path, "menu-action", "status-text", stubs={"osint": DOCTOR}, LANG="ko_KR.UTF-8")
    assert p.returncode == 0, p.stderr
    assert "문제가 1개 있어요:\n  - c.d broken thing\n" in p.stdout and "살펴볼 점이 1개" in p.stdout and "통과: 1개" in p.stdout
    p = sh(tmp_path, "menu-action", "status-text", stubs={"osint": "echo 'PASS a.b fine'"})
    assert "No problems found." in p.stdout and "Problems" not in p.stdout
    p = sh(tmp_path, "menu-action", "status-text", stubs={"osint": "echo 'no such file' >&2; exit 2"}, LANG="ko_KR.UTF-8")
    assert "no such file" in p.stdout and "문제가 없어요" not in p.stdout


def test_login_notice(tmp_path):
    brief = ("echo '2 actively exploited and 13 likely exploited vulnerabilities affect this system. 4 can be fixed now: "
             "run `osint update`. Details: osint security'")
    stubs = {"osint": brief, "systemctl": "exit 0", "notify-send": 'printf "%s\\n" "$@"'}
    change = [("/usr/local/bin/osint", str(tmp_path / "bin/osint")), ("/run/reboot-required", str(tmp_path))]
    out = sh(tmp_path, "secwatch-notify", stubs=stubs, change=change, LANG="ko_KR.UTF-8").stdout
    assert "\n보안\n" in out and "취약점이 2개, " in out and "취약점이 13개" in out and " 4개는 지금" in out and "다시 시작하세요" in out
    assert "exploited" not in out
    out = sh(tmp_path, "secwatch-notify", stubs=stubs, change=change).stdout
    assert "\nSecurity\n2 actively exploited" in out and not re.search("[가-힣]", out)
    # a sentence that is not known is shown, not swallowed
    out = sh(tmp_path, "secwatch-notify", stubs=stubs | {"osint": "echo 'something new'"}, change=change, LANG="ko_KR.UTF-8").stdout
    assert "\nsomething new\n" in out


def test_locks_are_closed_to_others(tmp_path):
    """Read permission is enough for flock: another user could stop every update."""
    for name, var in (("install-tool", "RUN_LOCK"), ("osint-update", "DP_LOCK")):
        code = re.search(rf'^\tumask 077; exec 9>"\${var}"; umask 022\n\tchmod 0600 "\${var}".*\n', (LIB / name).read_text(), re.MULTILINE)
        assert code, name
        lock = tmp_path / name
        for old in (False, True):         # also one that an older version left open
            if old:
                lock.chmod(0o644)
            subprocess.run(["bash", "-c", "umask 022\n" + code[0]], env={var: str(lock)}, check=True, timeout=30)
            assert stat.S_IMODE(lock.stat().st_mode) == 0o600
            assert "rw-r--r--" == oct_mode(tmp_path)


def oct_mode(tmp_path):
    subprocess.run(["bash", "-c", "umask 022; : > new"], cwd=tmp_path, check=True, timeout=30)
    return stat.filemode((tmp_path / "new").stat().st_mode)[1:]


ZENITY = """case " $* " in
	*" --progress "*) cat >/dev/null ;;
	*"--text=언어"*) echo ko ;;
	*" --list "*) printf '%s\\0' "$@" >"$HOME/net"; exit 1 ;;
esac"""


@pytest.mark.parametrize("live, mount, warned", [
    (True, "overlay rw,lowerdir=/run/live/rootfs/filesystem.squashfs/,upperdir=/run/live/overlay/rw,workdir=/run/live/overlay/work", True),
    (True, "", True),
    (True, "overlay rw,lowerdir=/x,upperdir=/run/live/persistence/sdb3/rw,workdir=/run/live/persistence/sdb3/work", False),
    (True, "ext4 rw,relatime", False),
    (False, "overlay rw,upperdir=/run/live/overlay/rw", False)])
def test_wizard_says_that_a_live_session_forgets(tmp_path, live, mount, warned):
    medium = tmp_path / "medium"
    if live:
        medium.mkdir()
    p = sh(tmp_path, "firstboot", "--again", change=[("/run/live/medium", str(medium)), ('[ "$(id -u)" -ne 0 ] || exit 0', ":"),
                                                     ("/run/osint-os/initial-password-pending", str(tmp_path / "no"))],
           stubs={"zenity": ZENITY, "findmnt": f"echo '{mount}'", "pgrep": "exit 1", "setxkbmap": "", "dbus-update-activation-environment": ""},
           XDG_RUNTIME_DIR=str(tmp_path))
    assert p.returncode == 0, p.stderr
    args = (tmp_path / "home/net").read_text().split("\0")
    text = next(a for a in args if a.startswith("--text="))
    assert "인터넷에 어떻게 연결할까요?" in text and ("컴퓨터를 끄면 케이스가 모두 사라져요" in text) == warned
    assert "연결 방식" in " ".join(args) and any(a.startswith("Tor 전용") for a in args)


@pytest.mark.parametrize("lang", ["ko", "en"])
def test_guide_opens_without_network_and_files(tmp_path, lang):
    stub = tmp_path / "bwrap"
    stub.write_text("#!/bin/bash -p\n[ \"${*: -1}\" = /usr/bin/true ] || printf '%s\\0' \"$@\"\n")
    stub.chmod(0o755)
    docs = tmp_path / "docs"
    docs.mkdir()
    home = tmp_path / "home"
    (home / "Downloads").mkdir(parents=True)
    (home / "cases/c1").mkdir(parents=True)
    script = tmp_path / "open-file"
    script.write_text((LIB / "open-file").read_text().replace("/usr/bin/bwrap", str(stub)).replace("/usr/share/osint-os/docs", str(docs)))

    def run(*args):
        return subprocess.run(["/bin/bash", "-p", str(script), "guide", *args], capture_output=True, text=True, timeout=30,
                              env={"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "ko_KR.UTF-8"})
    p = run(lang)
    assert p.returncode == 1 and "사용 설명서를 열 수 없어요" in p.stderr        # not there: says so
    (docs / f"GUIDE.{lang}.html").write_text("x")
    argv = run(lang).stdout.split("\0")[:-1]
    cut = argv.index("--")
    assert argv[cut + 1:] == ["/usr/bin/firefox-esr", "--no-remote", "--profile", f"{home}/.mozilla/guide", f"file://{docs}/GUIDE.{lang}.html"]
    box = argv[:cut]
    assert {"--unshare-net", "--unshare-pid", "--unshare-user"} <= set(box) and box[-4:] == ["--remount-ro", str(home), "--remount-ro", "/"]
    # Firefox stops with "Profile Missing" when it cannot make its list of profiles, although it is given a profile
    writable = [box[i + 1] for i in range(len(box) - 1) if box[i] == "--tmpfs"]
    assert {f"{home}/.mozilla", f"{home}/.config/mozilla"} <= set(writable)
    # nothing of the user but the look of the desktop, and that read-only
    mine = [(box[i], box[i + 1]) for i in range(len(box) - 2) if box[i].startswith(("--bind", "--ro-bind")) and box[i + 1].startswith(str(home))]
    assert all(how == "--ro-bind-try" and src.startswith((f"{home}/.config/", f"{home}/.local/share/", f"{home}/.fonts", f"{home}/.icons", f"{home}/.themes"))
               for how, src in mine)
    for bad in ((), ("de",), ("../../etc/passwd",), ("ko", "/etc/passwd")):
        assert run(*bad).returncode == 64


def test_update_from_the_menu_asks_for_a_new_password_first(tmp_path):
    pending = tmp_path / "pending"
    change = [("/run/osint-os/initial-password-pending", str(pending)),
              ("/usr/lib/osint-os/firstboot", str(tmp_path / "bin/firstboot"))]
    stubs = {"qterminal": 'echo "TERMINAL $*"', "osint": 'echo "osint $*"', "firstboot": 'echo "SET $*"'}
    pending.touch()
    p = sh(tmp_path, "menu-action", "update", stubs=stubs, change=change)
    assert p.returncode == 0 and p.stdout == "SET --password\n"                  # closed without choosing one
    p = sh(tmp_path, "menu-action", "update", stubs=stubs | {"firstboot": f"rm {pending}"}, change=change)
    assert p.returncode == 0 and "TERMINAL" in p.stdout and "update-text" in p.stdout
    p = sh(tmp_path, "menu-action", "update-text", stubs=stubs, change=change, LANG="ko_KR.UTF-8")
    assert "로그인 비밀번호를 입력하세요" in p.stdout and p.stdout.endswith("osint update\n")
