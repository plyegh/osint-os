"""Offline tests of os/overlay: Korean and English texts, the lock of the root helpers, the user guide.

  python3 -m pytest verify/tests"""
import json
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
    text = text.replace("\n. /usr/lib/osint-os/clipboard-lib.sh\n", f"\n. {LIB}/clipboard-lib.sh\nCLIP_PORT=${{TEST_PORT:-/none}}\n")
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


@pytest.mark.parametrize("stored, lang, uid, ui", [
    ("ko_KR.UTF-8\n", "en_US.UTF-8", 1000, "ko"), ("en_US.UTF-8\n", "ko_KR.UTF-8", 1000, "en"), ("ko_KR.UTF-8", "C.UTF-8", 1000, "ko"),
    ("ko; id\n", "en_US.UTF-8", 1000, "en"), ("", "ko_KR.UTF-8", 1000, "ko"), (None, "ko_KR.UTF-8", 1000, "ko"), ("ko_KR.UTF-8\n", "en_US.UTF-8", 0, "en")])
@pytest.mark.parametrize("shell", ["bash", "dash"])
def test_the_language_chosen_in_the_first_setup_wins(tmp_path, shell, stored, lang, uid, ui):
    """In a terminal that was open before; root goes by the environment that sudo and pkexec keep."""
    (tmp_path / "id").write_text(f"#!/bin/sh\necho {uid}\n")
    (tmp_path / "id").chmod(0o755)
    (tmp_path / ".config/osint-os").mkdir(parents=True)
    if stored is not None:
        (tmp_path / ".config/osint-os/locale").write_text(stored)
    p = subprocess.run([shell, "-euc", f'. {LIB}/lang.sh; t "$OSINT_UI" "$OSINT_UI"'], text=True, capture_output=True, timeout=30,
                       env={"PATH": f"{tmp_path}:/usr/bin:/bin", "HOME": str(tmp_path), "LANG": lang})
    assert (p.returncode, p.stdout, p.stderr) == (0, ui, "")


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
    assert "연결 방식" in " ".join(args) and "Tor 전용" in args
    # each choice says what it is for, none is "recommended"; the one that blocks the AI says so
    assert "권장" not in " ".join(args) and "AI 프로그램(Claude Code, Codex)과 Firefox는 막혀요" in args[args.index("Tor 전용") + 1]
    assert args[args.index("직접 연결") + 1].startswith("AI와 모든 기능")


# ------------------------------------------------------------------------------ clipboard with the host
RISK = {"ko": "켜 둔 동안에는 이 OS의 프로그램이 Mac에서 복사한 내용을 비밀번호까지 읽을 수 있고, Mac도 여기서 복사한 내용을 볼 수 있어요",
        "en": "while it is on, programs in this OS can read what you copy on the Mac, passwords too, and the Mac sees what you copy here"}
# notes each window; answers: language, then $YES to questions
CLIP_ZENITY = """printf '%s|' "$@" | tr '\\n' ' ' >>"$HOME/log"; echo >>"$HOME/log"
case " $* " in
	*" --progress "*) cat >/dev/null ;;
	*"--text=언어"*) echo "$UI" ;;
	*" --forms "*) rm -f "$PENDING"; printf 'x\\nx\\n' ;;
	*" --question "*) exit "${YES}" ;;
	*" --list "*) exit 1 ;;
esac"""
CLIP_STUBS = {"zenity": CLIP_ZENITY, "findmnt": "", "pgrep": "exit 1", "setxkbmap": "", "dbus-update-activation-environment": "",
              "sudo": 'echo "SUDO ppid=$PPID $*" >>"$HOME/log"; case "$*" in *" on") touch "$HOME/on" ;; *" off") rm "$HOME/on" ;; esac',
              "pkexec": "cat >/dev/null", "setsid": 'echo "SETSID $*" >>"$HOME/log"',
              "systemctl": '[ "$1" != is-enabled ] || [ -e "$HOME/on" ]'}


def clip(tmp_path, name, *args, ui="ko", port=True, pending=False, yes=0, **env):
    marker = tmp_path / "pending"
    if pending:
        marker.touch()
    change = [("/run/osint-os/initial-password-pending", str(marker))]
    if name == "firstboot":
        change.append(('[ "$(id -u)" -ne 0 ] || exit 0', ":"))
    else:
        change += [('[ "$(id -u)" -ne 0 ] ||', "true ||"), ("/usr/lib/osint-os/firstboot --password", f"rm {marker}")]
    p = sh(tmp_path, name, *args, stubs=CLIP_STUBS, change=change, TEST_PORT=str(tmp_path if port else tmp_path / "no"),
           XDG_RUNTIME_DIR=str(tmp_path), UI=ui, YES=str(yes), PENDING=str(marker), **env)
    assert p.returncode == 0, p.stderr
    return (tmp_path / "home/log").read_text().splitlines()


@pytest.mark.parametrize("ui", ["ko", "en"])
@pytest.mark.parametrize("port, pending, steps", [(True, True, 4), (True, False, 3), (False, True, 3), (False, False, 2)])
def test_wizard_asks_for_the_clipboard_only_with_a_port(tmp_path, ui, port, pending, steps):
    log = clip(tmp_path, "firstboot", "--again", ui=ui, port=port, pending=pending, yes=1)
    assert "오른쪽 Option(Mac), 한/영 키, Shift+Space" in log[0]
    titles = [re.search(r"--title=.*?\((\d/\d)\)", line)[1] for line in log if "--title=" in line]
    assert titles == [f"{n}/{steps}" for n in range(1, steps + 1)]
    asked = [line for line in log if "--question|" in line]
    assert len(asked) == port
    if port:
        assert RISK[ui] in asked[0] and "--default-cancel|" in asked[0]
        on, no = ("켜기", "나중에 (꺼진 채로)") if ui == "ko" else ("Turn on", "Later (stays off)")
        assert f"--ok-label={on}|" in asked[0] and f"--cancel-label={no}|" in asked[0]
    assert not any("SUDO" in line or "SETSID" in line for line in log) and not (tmp_path / "home/on").exists()


def test_wizard_turns_it_on_at_once_with_one_password(tmp_path):
    log = clip(tmp_path, "firstboot", "--again", pending=True)
    sudo = [line for line in log if line.startswith("SUDO")]
    assert [line.split(" ", 2)[2] for line in sudo] == ["-A -v", "-A /usr/lib/osint-os/osint-clipboard on"]
    assert len({line.split()[1] for line in sudo}) == 1         # one parent process: sudo asks once
    assert "SETSID -f /usr/lib/osint-os/clipboard-share agent" in log


def test_menu_turns_it_on_and_off(tmp_path):
    log = clip(tmp_path, "clipboard-share", pending=True, LANG="ko_KR.UTF-8")
    assert "SETSID -f /usr/lib/osint-os/clipboard-share agent" in log and any("켰어요" in line for line in log)
    (tmp_path / "home/log").unlink()
    log = clip(tmp_path, "clipboard-share", LANG="en_US.UTF-8")
    assert [line.split(" ", 2)[2] for line in log if "SUDO" in line] == ["-A /usr/lib/osint-os/osint-clipboard off"]       # no "-v"
    assert any("It is off" in line for line in log) and not (tmp_path / "home/on").exists()


def test_menu_without_a_port_explains(tmp_path):
    log = clip(tmp_path, "clipboard-share", port=False)
    assert len(log) == 1 and "UTM" in log[0] and "virt-manager" in log[0] and "SUDO" not in log[0]


def test_clipboard_texts_have_both_languages():
    text = (LIB / "clipboard-lib.sh").read_text()
    ko, en = (set(re.findall(r"\[(\w+)\]=", part)) for part in text.split("\n\telse\n", 1))
    assert ko == en == set(re.findall(r"C\[(\w+)\]", text + (LIB / "clipboard-share").read_text() + (LIB / "firstboot").read_text())) | {"title"}


@pytest.mark.parametrize("args", [[], ["on", "x"], ["ON"], ["status", "--json "], ["--json"], ["off;id"]])
def test_clipboard_helper_takes_only_its_forms(tmp_path, args):
    p = sh(tmp_path, "osint-clipboard", *args, stubs={"systemctl": "echo RAN >&2", "pkill": "echo RAN >&2"})
    assert p.returncode == 1 and "usage" in p.stderr and "RAN" not in p.stderr


@pytest.mark.parametrize("enabled, port, daemon, state", [
    (False, True, False, "off"), (True, False, False, "waiting"), (True, True, True, "on"), (True, True, False, "broken")])
def test_clipboard_status(tmp_path, enabled, port, daemon, state):
    stubs = {"systemctl": f'case "$1" in is-enabled) exit {int(not enabled)} ;; is-active) exit {int(not daemon)} ;; esac', "pgrep": "exit 1"}
    p = sh(tmp_path, "osint-clipboard", "status", "--json", stubs=stubs,
           change=[("/dev/virtio-ports/com.redhat.spice.0", str(tmp_path if port else tmp_path / "no"))])
    got = json.loads(p.stdout)
    assert got["state"] == state and (got["enabled"], got["port"], got["daemon"], got["agent"]) == (enabled, port, daemon, False)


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
