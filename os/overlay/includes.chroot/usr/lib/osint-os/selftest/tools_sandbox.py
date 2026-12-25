"""Start every program named in a module's requires_bins inside the engine sandbox.

Read from stdin by checks.d/95-tools.sh and 73-watch.sh with the application's Python, as the investigator user.
Prints one self-test line (tools.<first argument>.<program>) per program; further arguments select programs. The arguments are real ones where a plain --version would
not load the tool's data files; nothing gets a network.
A program that starts may still have lost its AppArmor profile, so a probe in its place says under which it runs:
tools.<first argument>.label for the programs without a profile of their own, and as part of the line of the two
that have one (osint-parser)."""
import asyncio
import re
import sys
from pathlib import Path

from osint_os.core import sandbox
from osint_os.core.runtime import default_registry
from osint_os.core.sandbox import find_binary, run_sandboxed

ARGS = {
    "exiftool": ["-ver"],
    "pdftotext": ["-v"],
    "ffmpeg": ["-hide_banner", "-version"],
    "theHarvester": ["-d", "example.invalid", "-b", "crtsh", "-l", "1", "-q"],
    "dnsrecon": ["--help"],
    "gitxray": ["--help"],
    "waymore": ["--help"],
    "tesseract": ["--list-langs"],
    "osint-codes": ["qr.pgm"],
    "osint-c2pa": ["signed.jpg", "none.pem", "none.pem"],   # on no list of known signers
}
SAMPLES = Path("/usr/lib/osint-os/selftest/samples")
FILES = {"osint-codes": ("qr.pgm",), "osint-c2pa": ("signed.jpg", "none.pem")}   # none.pem: empty
# words that must be in the output
NEEDS = {"tesseract": ("eng", "kor", "jpn", "chi_sim", "chi_tra", "rus", "ukr", "ara"),
         "osint-codes": ("https://example.org/osint-os-self-test",),
         "osint-c2pa": ("claimSignature.validated", "signingCredential.untrusted")}
BROKEN = re.compile(r"Traceback \(most recent|FileNotFoundError|ModuleNotFoundError|ImportError|PermissionError"
                    r"|error while loading shared|cannot open shared object|bwrap: |Operation not permitted")
WHERE = sys.argv[1]
# Profiles that must be in force around the programs, and the one of the two readers of strangers' files.
AROUND = {"studio": {"osint-studio", "osint-tool"}, "gateway": {"osint-gatewayd"}, "watch": {"osint-watch"}}
PARSER = "osint-parser"
SHIMS = {n: f"/usr/lib/osint-os/tool-shims/{n}.py" for n in FILES}
# Refused by a quiet rule of osint-parser, and in no other profile: leaves nothing in the kernel log.
PROBE = b"""import socket
with open("/proc/self/attr/apparmor/current", encoding="ascii") as f:
    print("label", f.read().strip("\\0\\n "))
try:
    socket.socket(socket.AF_INET).close()
    print("socket possible")
except PermissionError:
    print("socket refused")
"""
NONZERO_OK = {"theHarvester", "waymore", "gitxray"}   # exit != 0 without network / for --help


def line(status, name, detail):
    print(status, f"tools.{WHERE}.{name}", re.sub(r"[^\x20-\x7e]", " ", detail)[:200], flush=True)


async def confinement(name):
    """What is wrong with the profiles around <name>, or "". The probe takes the place of the program behind the same
    launcher; None: any program without a profile of its own (the interpreter)."""
    build = sandbox.build_bwrap_argv

    def with_probe(*args, workdir, **kw):
        argv = build(*args, workdir=workdir, **kw)
        end = argv.index("--")
        return [*argv[:end], "--ro-bind", f"{workdir}/label.py", SHIMS[name], *argv[end:]]

    if name:
        sandbox.build_bwrap_argv = with_probe
    try:
        prog = name or "python3"
        res = await run_sandboxed([prog] if name else [prog, "-I", "label.py"], allowed_bins=(prog,), timeout=240,
                                  network=False, workdir_files={"label.py": PROBE})
    except Exception as e:  # noqa: BLE001 - any failure is the result of this check
        return f"its profile could not be checked: {type(e).__name__}: {e}"
    finally:
        sandbox.build_bwrap_argv = build
    text = res.stdout.decode("utf-8", "replace")
    m = re.search(r"(?m)^label (.*)$", text)
    if not m:
        return f"its profile could not be checked: {(text + res.stderr.decode('utf-8', 'replace')).strip()[-120:]}"
    want = AROUND.get(WHERE, set())
    if name:        # osint-parser takes the place of osint-tool
        want = want - {"osint-tool"} | {PARSER}
    got = re.fullmatch(r"(\S+) \(enforce\)", m[1])
    if want - set(got[1].split("//&") if got else ()):
        return f"runs as {m[1]}, not under {' and '.join(sorted(want))}"
    if name and "socket refused" not in text:
        return f"runs as {m[1]}, but can open a network socket"
    return ""


async def main():
    need = {}
    for module in default_registry().values():
        for name in module.requires_bins:
            need.setdefault(name, []).append(module.name)
    if not need:
        line("FAIL", "modules", "no module with an external program found")
    for name in sorted(set(sys.argv[2:]) - need.keys()):
        line("FAIL", name, "no module uses it: choose another program for this check")
    for name in sorted(need.keys() & set(sys.argv[2:]) if sys.argv[2:] else need):
        used = "used by " + ", ".join(sorted(need[name]))
        if find_binary(name) is None:
            line("FAIL", name, f"not installed, {used}")
            continue
        try:
            files = {f: (SAMPLES / f).read_bytes() if f != "none.pem" else b"" for f in FILES.get(name, ())}
            res = await run_sandboxed([name, *ARGS.get(name, ["--version"])], allowed_bins=(name,),
                                      timeout=240, network=False, workdir_files=files)
        except Exception as e:  # noqa: BLE001 - any failure is the result of this check
            line("FAIL", name, f"{type(e).__name__}: {e}")
            continue
        text = (res.stdout + b"\n" + res.stderr).decode("utf-8", "replace")
        m = BROKEN.search(text)
        missing = [x for x in NEEDS.get(name, ()) if x not in re.split(r"[\s\",]+", text)]
        if res.timed_out:
            line("FAIL", name, "no end within 240 s")
        elif m:
            line("FAIL", name, f"does not start in the sandbox: {text[m.start():][-200:]}")
        elif res.returncode != 0 and name not in NONZERO_OK:
            line("FAIL", name, f"exit {res.returncode}: {text.strip()[-150:]}")
        elif missing:
            line("FAIL", name, f"missing: {', '.join(missing)}")
        elif not text.strip():
            line("FAIL", name, "no output")
        elif name in FILES and (wrong := await confinement(name)):
            line("FAIL", name, wrong)
        else:
            line("PASS", name, f"{f'works under {PARSER}' if name in FILES else 'starts'}, {used}")
    if WHERE in AROUND:
        wrong = await confinement(None)
        line("FAIL" if wrong else "PASS", "label",
             "programs: " + (wrong or f"under {' and '.join(sorted(AROUND[WHERE]))}"))


sys.exit(asyncio.run(main()))
