"""Offline tests of self-test checks (role 13): what an updated system kept is no fault, only root can say so, and a check
that could not look at anything does not pass. The real scripts run with stand-ins for the commands they ask.

  python3 -m pytest verify/tests"""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).parents[2]
SELFTEST = REPO / "os/overlay/includes.chroot/usr/lib/osint-os/selftest"
BASELINE = re.findall(r"(?m)^(/\S+) ", (REPO / "verify/expectations/setuid-baseline.txt").read_text())
OLD = {"/usr/bin/crontab": ("cron", "crontab"), "/usr/bin/dotlockfile": ("liblockfile-bin", "mail"),
       "/usr/bin/plocate": ("plocate", "plocate")}
KEPT = "/var/lib/osint-os/kept-packages"


class Box:
    """A check in a directory of its own. Commands are shell functions; "stat" answers for the list of the update."""

    def __init__(self, base: Path):
        self.base = base
        (base / "checks.d").mkdir()
        self.kept = base / "kept-packages"
        self.kept_stat = "0 0 644 1"
        self.packages = {"dpkg"}
        self.stubs = {
            "id": "echo 0", "getcap": ":", "journalctl": "echo 'apparmor=\"STATUS\"'", "dmesg": ":",
            "getent": '[ "$2" = root ] || return 2; echo root:x:0:', "systemctl": "echo",
            "find": self.finds(BASELINE),
        }

    @staticmethod
    def finds(files, rc=0):
        listed = " ".join(files)
        return (f'case "$*" in *"-uid 0"*) echo ok ;; *6000*) printf "%s\\0" {listed}; return {rc} ;; '
                f'*"-path /usr/bin "*) printf "%s\\0" /usr/bin; return {rc} ;; esac')

    def run(self, name: str) -> dict[str, tuple[str, str]]:
        put = "s#/var/lib/osint-os/kept-packages#" + str(self.kept) + "#"
        for src in (SELFTEST / "lib.sh", SELFTEST / "checks.d" / f"{name}.sh"):
            text = src.read_text()
            a, b = put.split("#")[1:3]
            (self.base / src.relative_to(SELFTEST)).write_text(text.replace(a, b))
        owners = " ".join(f'"-S {f}") echo "{p}: {f}" ;;' for f, (p, _) in OLD.items())
        modes = " ".join(f'*"{f}") echo "2755 root {g}" ;;' for f, (_, g) in OLD.items())
        self.stubs["dpkg-query"] = f'case "$*" in {owners} ' + " ".join(
            f'*" {p}") echo installed ;;' for p in sorted(self.packages)) + " *) return 1 ;; esac"
        self.stubs["stat"] = (f'case "$*" in "-c %u %g %a %h {self.kept}") echo "{self.kept_stat}" ;; '
                              f'{modes} *) command stat "$@" ;; esac')
        head = "".join(f"{k}() {{ {v}; }}\nexport -f {k}\n" for k, v in self.stubs.items())
        r = subprocess.run(["bash", "-c", head + f'exec bash "{self.base}/checks.d/{name}.sh"'],
                           capture_output=True, text=True, timeout=60, check=False)
        rows = re.findall(r"(?m)^(PASS|FAIL|WARN|SKIP|INFO) (\S+) (.*)$", r.stdout)
        assert rows, r.stderr
        return {i: (s, d) for s, i, d in rows}


@pytest.fixture
def box(tmp_path) -> Box:
    return Box(tmp_path)


# ------------------------------------------------------------------------------ 52-rights.sh
def test_the_image_passes(box):
    got = box.run("52-rights")
    assert {i: s for i, (s, _) in got.items()} == {
        "fs.setuid": "PASS", "fs.capabilities": "PASS", "fs.world_writable": "PASS", "auth.empowered_groups": "PASS"}


def updated(box: Box) -> None:
    box.kept.write_text("cron: /etc/cron.d/mine\nliblockfile-bin: needed by cron\n")
    box.packages |= {"cron", "liblockfile-bin", "plocate"}
    box.stubs["find"] = box.finds([*BASELINE, *OLD])


def test_programs_of_kept_packages_are_no_fault_on_an_updated_system(box):
    updated(box)
    got = box.run("52-rights")
    assert got["fs.setuid"][0] == "PASS" and got["fs.setgid_kept"][0] == "INFO"
    assert all(f in got["fs.setgid_kept"][1] for f in OLD)


@pytest.mark.parametrize("why", ["image", "owner", "mode", "form", "link", "package"])
def test_the_same_programs_are_a_fault_elsewhere(box, why):
    updated(box)
    if why == "image":
        box.kept.unlink()
    elif why == "owner":
        box.kept_stat = "1000 1000 644 1"
    elif why == "mode":
        box.kept_stat = "0 0 666 1"
    elif why == "form":
        box.kept.write_text("cron: x\nanything goes\n")
    elif why == "link":
        box.kept.rename(box.base / "real")
        box.kept.symlink_to(box.base / "real")
    else:
        box.packages.remove("cron")
    status, detail = box.run("52-rights")["fs.setuid"]
    assert status == "FAIL" and "/usr/bin/crontab" in detail
    assert "statoverride" not in detail         # would break cron


def test_another_program_is_a_fault_on_an_updated_system_too(box):
    updated(box)
    box.stubs["find"] = box.finds([*BASELINE, *OLD, "/usr/bin/evil"])
    status, detail = box.run("52-rights")["fs.setuid"]
    assert status == "FAIL" and "/usr/bin/evil" in detail and "crontab" not in detail


@pytest.mark.parametrize(("command", "body", "check", "status"), [
    ("find", "return 1", "fs.setuid", "FAIL"), ("find", ":", "fs.setuid", "FAIL"),
    ("find", ":", "fs.world_writable", "FAIL"),
    ("find", Box.finds(BASELINE, 1), "fs.setuid", "WARN"),
    ("find", Box.finds(BASELINE, 1), "fs.world_writable", "WARN"),
    ("getcap", "return 1", "fs.capabilities", "FAIL"),
    ("getent", "return 1", "auth.empowered_groups", "FAIL"),
    ("getent", '[ "$2" != empower ] || { echo empower:x:9:anna; return; }; [ "$2" = root ] || return 2',
     "auth.empowered_groups", "FAIL"),
])
def test_a_search_that_does_not_work_does_not_pass(box, command, body, check, status):
    box.stubs[command] = body
    assert box.run("52-rights")[check][0] == status


# ------------------------------------------------------------------------------ 40-services.sh: packages
def test_a_package_that_the_update_kept_is_told(box, tmp_path):
    text = (SELFTEST / "checks.d/40-services.sh").read_text()
    names = tmp_path / "removed-packages.txt"
    names.write_text("forbid dnsmasq-base\nforbid telnet\n")
    assert "LIST=/usr/lib/osint-os/removed-packages.txt" in text
    box.stubs["sed"] = f'command sed "${{@/#\\/usr\\/lib\\/osint-os\\/removed-packages.txt/{str(names).replace("/", chr(92) + "/")}}}"'
    assert box.run("40-services")["packages.forbidden"][0] == "PASS"
    box.packages.add("dnsmasq-base")
    assert box.run("40-services")["packages.forbidden"][0] == "FAIL"
    box.kept.write_text("dnsmasq-base: you share a network connection\n")
    got = box.run("40-services")
    assert got["packages.forbidden"][0] == "PASS" and "you share a network" in got["packages.kept"][1]
    box.packages.add("telnet")                  # came later: nobody left it on purpose
    status, detail = box.run("40-services")["packages.forbidden"]
    assert status == "FAIL" and "telnet" in detail and "dnsmasq" not in detail
    box.kept_stat = "1000 1000 644 1"
    got = box.run("40-services")
    assert "dnsmasq-base" in got["packages.forbidden"][1] and got["packages.kept_list"][0] == "WARN"
    box.packages.clear()                        # dpkg gives no answer
    assert box.run("40-services")["packages.forbidden"][0] == "FAIL"


# ------------------------------------------------------------------------------ the other checks: a command without an answer
@pytest.mark.parametrize(("check", "command", "body", "ids"), [
    ("40-services", "systemctl", "return 1", ["service.sshd"]),
    ("50-auth", "sudo", "return 1", ["auth.sudo_effective"]),
    ("50-auth", "id", "[ $1 != -u ] || echo 0", ["auth.kali_trusted"]),
    ("50-auth", "systemctl", "return 1", ["auth.tty_autologin"]),
    ("70-apt", "apt-config", "return 1", ["apt.no_build_proxy", "apt.seccomp"]),
    ("80-privacy", "pgrep", "return 127", ["vm.vbox_clipboard", "vm.vmware_user", "vm.spice_vdagent", "vm.clipboard_units"]),
])
def test_no_answer_is_no_pass(box, check, command, body, ids):
    box.stubs[command] = body
    got = box.run(check)
    assert {i: got[i][0] for i in ids} == {i: "WARN" if i == "service.sshd" else "FAIL" for i in ids}


def test_the_same_checks_pass_with_an_answer(box):
    box.stubs |= {"id": "[ $1 = -u ] && echo 0 || echo osint audio",
                  "sudo": "echo '(root) NOPASSWD: /usr/lib/osint-os/osint-net status'",
                  "systemctl": '[ "$1" != cat ] || echo "ExecStart=-/usr/sbin/agetty - linux"'}
    got = box.run("50-auth")
    assert {got[i][0] for i in ("auth.sudo_effective", "auth.kali_trusted", "auth.tty_autologin")} == {"PASS"}


# ------------------------------------------------------------------------------ 80-privacy.sh: clipboard with the host
@pytest.mark.parametrize(("state", "running", "status", "word"), [
    ("disabled", "", "PASS", "off"), ("disabled", "spice-vdagent", "FAIL", "agent of the session"),
    ("disabled", "spice-vdagentd", "FAIL", "daemon"), ("enabled", "", "WARN", "no port"), ("not-found", "", "FAIL", "not-found")])
def test_the_clipboard_is_off_or_said(box, state, running, status, word):
    box.stubs["pgrep"] = f'case "$2" in systemd|"{running or "-"}") return 0 ;; *) return 1 ;; esac'
    box.stubs["systemctl"] = f'case "$*" in *is-enabled*) echo {state} ;; esac'
    got = box.run("80-privacy")
    assert got["vm.spice_vdagent"][0] == status and word in got["vm.spice_vdagent"][1]
    assert got["vm.clipboard_units"][0] == "FAIL"           # nothing is there on this computer


# ------------------------------------------------------------------------------ 30-firewall.sh: ifupdown
@pytest.mark.parametrize(("state", "ifup", "status"), [
    ("not-found", True, "FAIL"), ("", True, "FAIL"), ("", False, "FAIL"), ("not-found", False, "PASS"),
    ("masked", True, "PASS"), ("loaded", True, "FAIL")])
def test_the_guard_of_ifupdown_needs_units(tmp_path, state, ifup, status):
    """A part of the script: the rest needs a firewall."""
    text = (SELFTEST / "checks.d/30-firewall.sh").read_text()
    part = text[text.index("# The same for interfaces in /etc/network/interfaces"):text.index("# Nothing else may hook in")]
    program = tmp_path / "ifup"
    if ifup:
        program.touch()
    part = part.replace("/usr/sbin/ifup", str(program))
    r = subprocess.run(["bash", "-c", f'. "{SELFTEST}/lib.sh"\nsystemctl() {{ case "$*" in *LoadState*) echo "{state}" ;; esac; }}\n{part}'],
                       capture_output=True, text=True, timeout=30, check=True)
    assert r.stdout.startswith(f"{status} firewall.ifupdown_guard ")


# ------------------------------------------------------------------------------ the kernel log
def test_no_kernel_log_is_not_no_denials():
    """Every "no denials" asks first whether there is a log."""
    for name in ("22-apparmor-osint", "73-watch", "95-tools"):
        text = (SELFTEST / f"checks.d/{name}.sh").read_text()
        assert "kernel_log" in text and "journalctl -k" not in text and "the kernel log cannot be read" in text
    r = subprocess.run(["bash", "-c", f'. "{SELFTEST}/lib.sh"\njournalctl() {{ :; }}; dmesg() {{ :; }}; kernel_log'], check=False)
    assert r.returncode == 1
    text = (SELFTEST / "checks.d/22-apparmor-osint.sh").read_text()
    pattern = re.search(r"grep -E '(profile=\"osint-\([^']*)' \|\| true\)\"", text)[1]
    assert re.search(pattern, 'apparmor="DENIED" profile="osint-parser" name="/x"')


# ------------------------------------------------------------------------------ tools_sandbox.py
FAKE = '''
import json, os, types
class sandbox: pass
def build_bwrap_argv(bwrap, binary, args, *, workdir, **kw): return ["bwrap", "--unshare-all", "--", binary]
def find_binary(name): return "/usr/bin/" + name
async def run_sandboxed(argv, *, allowed_bins, timeout, network, workdir_files):
    from osint_os.core import sandbox
    cmd = sandbox.build_bwrap_argv("bwrap", argv[0], argv[1:], workdir="/w")
    labels = json.loads(os.environ["LABELS"])
    out = {"osint-codes": "https://example.org/osint-os-self-test", "exiftool": "13"}.get(argv[0], "")
    if argv[0] == "python3" or "/w/label.py" in cmd:
        assert "label.py" in workdir_files
        if argv[0] != "python3":
            i = cmd.index("--ro-bind")
            assert cmd[i + 1:i + 4] == ["/w/label.py", "/usr/lib/osint-os/tool-shims/osint-codes.py", "--"]
        out = labels[argv[0]]
    return types.SimpleNamespace(returncode=0, timed_out=False, stdout=out.encode(), stderr=b"")
'''
G, W = "osint-gatewayd", "osint-watch"


@pytest.mark.parametrize(("where", "around", "codes", "socket", "failed"), [
    ("gateway", f"{G} (enforce)", f"{G}//&osint-parser (enforce)", "refused", set()),
    ("watch", f"{W} (enforce)", f"osint-parser//&{W} (enforce)", "refused", set()),
    ("studio", "osint-studio//&osint-tool (enforce)", "osint-parser//&osint-studio (enforce)", "refused", set()),
    ("sandbox", "unconfined", "osint-parser (enforce)", "refused", set()),
    ("gateway", f"{G} (enforce)", f"{G} (enforce)", "possible", {"osint-codes"}),          # as in the first 0.8.0
    ("gateway", f"{G} (enforce)", f"{G}//&osint-parser (enforce)", "possible", {"osint-codes"}),
    ("gateway", "unconfined", "osint-parser (enforce)", "refused", {"osint-codes", "label"}),
    ("studio", "osint-studio (enforce)", "osint-parser//&osint-studio (enforce)", "refused", {"label"}),
    ("sandbox", "unconfined", "unconfined", "possible", {"osint-codes"}),
    ("sandbox", "unconfined", "osint-parser (complain)", "possible", {"osint-codes"}),
])
def test_a_lost_profile_is_a_fault(tmp_path, where, around, codes, socket, failed):
    core = tmp_path / "osint_os/core"
    core.mkdir(parents=True)
    for f in (tmp_path / "osint_os/__init__.py", core / "__init__.py"):
        f.touch()
    (core / "sandbox.py").write_text(FAKE)
    (core / "runtime.py").write_text(
        "import types\ndef default_registry():\n    m = types.SimpleNamespace\n"
        "    return {1: m(name='a', requires_bins=('osint-codes',)), 2: m(name='b', requires_bins=('exiftool',))}\n")
    script = tmp_path / "tools_sandbox.py"
    samples = tmp_path / "samples"
    samples.mkdir()
    (samples / "qr.pgm").write_bytes(b"x")
    script.write_text((SELFTEST / "tools_sandbox.py").read_text().replace("/usr/lib/osint-os/selftest/samples", str(samples)))
    labels = {"python3": f"label {around}\nsocket possible\n", "osint-codes": f"label {codes}\nsocket {socket}\n"}
    r = subprocess.run([sys.executable, str(script), where], env={"LABELS": json.dumps(labels), "PYTHONPATH": str(tmp_path)},
                       capture_output=True, text=True, timeout=30, check=False)
    rows = {name: status for status, name in re.findall(rf"(?m)^(PASS|FAIL) tools\.{where}\.(\S+)", r.stdout)}
    assert {"osint-codes", "exiftool"} <= rows.keys(), r.stdout + r.stderr
    assert ("label" in rows) is (where != "sandbox")
    assert {n for n, s in rows.items() if s == "FAIL"} == failed, r.stdout


def test_profiles_put_both_labels_on_the_readers():
    """"Px -> <profile>//&osint-parser", one line each without a pattern: why is written there."""
    etc = REPO / "os/overlay/includes.chroot/etc/apparmor.d"
    for profile in (G, W):
        text = (etc / profile).read_text()
        for tool in ("osint-codes", "osint-c2pa"):
            assert re.search(rf"(?m)^  /usr/local/bin/{tool} Px -> {profile}//&osint-parser,$", text)
