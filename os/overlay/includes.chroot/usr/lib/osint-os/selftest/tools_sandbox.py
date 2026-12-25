"""Start every program named in a module's requires_bins inside the engine sandbox.

Read from stdin by checks.d/95-tools.sh and 73-watch.sh with the application's Python, as the investigator user.
Prints one self-test line (tools.<first argument>.<program>) per program; further arguments select programs. The arguments are real ones where a plain --version would
not load the tool's data files; nothing gets a network."""
import asyncio
import re
import sys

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
}
NEEDS = {"tesseract": ("eng", "kor")}   # lines that must be in the output
BROKEN = re.compile(r"Traceback \(most recent|FileNotFoundError|ModuleNotFoundError|ImportError|PermissionError"
                    r"|error while loading shared|cannot open shared object|bwrap: |Operation not permitted")
WHERE = sys.argv[1]
NONZERO_OK = {"theHarvester", "waymore", "gitxray"}   # exit != 0 without network / for --help


def line(status, name, detail):
    print(status, f"tools.{WHERE}.{name}", re.sub(r"[^\x20-\x7e]", " ", detail)[:200], flush=True)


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
            res = await run_sandboxed([name, *ARGS.get(name, ["--version"])], allowed_bins=(name,),
                                      timeout=240, network=False)
        except Exception as e:  # noqa: BLE001 - any failure is the result of this check
            line("FAIL", name, f"{type(e).__name__}: {e}")
            continue
        text = (res.stdout + b"\n" + res.stderr).decode("utf-8", "replace")
        m = BROKEN.search(text)
        missing = [x for x in NEEDS.get(name, ()) if x not in text.split()]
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
        else:
            line("PASS", name, f"starts, {used}")


sys.exit(asyncio.run(main()))
