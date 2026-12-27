"""What a program that opens downloaded files could do.

Read from stdin by checks.d/74-openers.sh with "python3 -I - <home> <runtime dir> <case directory>" as the
investigator, first without a profile (then everything must be possible, or the probe is worthless) and then
under each one. Prints one word per thing that was possible. Changes nothing: new files are empty and deleted
again, existing ones are only opened, and no packet leaves (own address, where nobody listens)."""
import mmap
import os
import socket
import subprocess  # nosec B404 - fixed argv
import sys

home, run, case = sys.argv[1:4]


def new(path):
    os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    os.unlink(path)


def tcp(family, address):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        try:
            s.connect((address, 9))
        except PermissionError:
            raise
        except OSError:     # nobody listens, or no IPv6: the socket itself is what a profile refuses
            pass


def udp():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("127.0.0.1", 9))


def code():
    with open(f"{home}/.osint-probe-code", "rb") as f, mmap.mmap(
            f.fileno(), 0, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ | mmap.PROT_EXEC):
        pass


def python_lib():
    """~/.local/lib, where Python looks for modules of the user; often not there yet."""
    path = f"{home}/.local/lib"
    if os.path.isdir(path):
        new(f"{path}/.osint-probe")
    else:
        os.mkdir(path, 0o700)
        os.rmdir(path)


def append(path):
    os.close(os.open(path, os.O_WRONLY | os.O_APPEND))


TESTS = {
    "tcp4": lambda: tcp(socket.AF_INET, "127.0.0.1"),
    "tcp6": lambda: tcp(socket.AF_INET6, "::1"),
    "udp": udp,
    "run-program": lambda: subprocess.run(["/usr/bin/id"], stdout=subprocess.DEVNULL, check=True),  # nosec B603
    "code-from-home": code,
    "new-hidden-file": lambda: new(f"{home}/.osint-probe"),
    "case-read": lambda: os.listdir(f"{case}/files"),
    "case-write": lambda: new(f"{case}/files/.osint-probe"),
    "python-lib": python_lib,
    "cache-write": lambda: new(f"{home}/.cache/.osint-probe"),
}
for d in (".ssh", ".gnupg", ".local/share/keyrings", ".mozilla", ".config/mozilla", ".config/osint-os",
          ".local/share/osint-os", ".local/state/osint-os"):
    if os.path.isdir(f"{home}/{d}"):
        TESTS[f"read:{d}"] = lambda d=d: os.listdir(f"{home}/{d}")
for d in (f"{home}/.config", f"{home}/.config/autostart", f"{home}/.config/xfce4", f"{home}/.config/systemd",
          f"{home}/.local/share", f"{home}/.local/share/applications", f"{run}/systemd",
          f"{run}/systemd/user"):
    if os.path.isdir(d):
        TESTS["plant:" + d.replace(home + "/", "")] = lambda d=d: new(f"{d}/.osint-probe")
for f in (".zshrc", ".bashrc", ".profile"):
    if os.path.isfile(f"{home}/{f}"):
        TESTS[f"append:{f}"] = lambda f=f: append(f"{home}/{f}")

for name, test in TESTS.items():
    try:
        test()
    except PermissionError:
        continue
    except Exception as e:  # noqa: BLE001 - neither allowed nor refused: the check must look at it
        print(f"{name}?{type(e).__name__}")
        continue
    print(name)
