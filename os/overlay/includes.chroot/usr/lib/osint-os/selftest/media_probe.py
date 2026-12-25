"""Run the picture and video modules on real files with the osint command, as the investigator does.

Read from stdin by checks.d/92-media.sh with the application's Python, as the user osint.
Arguments: the osint command, the directory with the samples. Cases, settings and state are in a directory of
their own that is deleted at the end. Prints one self-test line (osint.media.<what>) per file."""
import json
import os
import re
import subprocess  # nosec B404 - fixed argv
import sys
import tempfile
from pathlib import Path

OSINT, SAMPLES = sys.argv[1], Path(sys.argv[2])
URL = "https://example.org/osint-os-self-test"


def line(status, name, detail):
    print(status, f"osint.media.{name}", re.sub(r"[^\x20-\x7e]", " ", detail)[:200], flush=True)


def osint(*args):
    res = subprocess.run([OSINT, *args], capture_output=True, timeout=240, check=False,  # nosec B603
                         stdin=subprocess.DEVNULL)
    return res.returncode, res.stdout.decode("utf-8", "replace"), res.stderr.decode("utf-8", "replace")


def run(path, module):
    """(entities, problem) of one module on one file."""
    rc, out, err = osint("run", str(path), "--case", "selftest", "-m", module, "--json")
    found, problem = [], ""
    for row in out.splitlines():
        ev = json.loads(row) if row.startswith("{") else {}
        data = ev.get("data", {})
        if ev.get("kind") == "entity":
            found.append(data)
        elif ev.get("kind") == "module_error" or data.get("skipped") is True:
            problem = str(data.get("message", "failed"))
    return found, problem or ("" if rc == 0 else f"exit {rc}: {err.strip()[-150:]}")


def codes(folder):
    found, problem = run(SAMPLES / "qr.png", "media.codes")
    urls = [e["value"] for e in found if e["type"] == "url"]
    return urls == [URL], problem or f"QR code read: {urls}"


def signature(path, want):
    found, problem = run(path, "media.signature")
    got = [e["attrs"]["c2pa"].get("result") for e in found if "c2pa" in e["attrs"]]
    return bool(got) and set(got) == {want}, problem or f"result {got}, expected {want}"


def altered(folder):
    data = bytearray((SAMPLES / "signed.jpg").read_bytes())
    data[-198] ^= 1                       # one value in the tables of the picture itself, after the signature
    (folder / "altered.jpg").write_bytes(data)
    return signature(folder / "altered.jpg", "altered")


def frames(folder):
    found, problem = run(SAMPLES / "video.mp4", "media.frames")
    n = sum(e["type"] == "image" and e["attrs"].get("role") == "video_frame" for e in found)
    return n >= 2, problem or f"{n} frames of a 2 s video"


CHECKS = {
    "codes": codes,
    "signature_unknown": lambda folder: signature(SAMPLES / "signed.jpg", "unknown_signer"),
    "signature_altered": altered,
    "signature_none": lambda folder: signature(SAMPLES / "plain.jpg", "none"),
    "frames": frames,
}


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="osint-selftest-") as tmp:
        # "case new" also selects the case: that choice, a setting, must stay what the person made it
        os.environ.update(OSINT_CASES_DIR=f"{tmp}/cases", XDG_CONFIG_HOME=f"{tmp}/config",
                          XDG_STATE_HOME=f"{tmp}/state")
        rc, _, err = osint("case", "new", "selftest")
        for name, check in CHECKS.items():
            if rc != 0:
                line("FAIL", name, f"no case: {err.strip()[-150:]}")
                continue
            try:
                ok, detail = check(Path(tmp))
            except Exception as e:  # noqa: BLE001 - any failure is the result of this check
                ok, detail = False, f"{type(e).__name__}: {e}"
            line("PASS" if ok else "FAIL", name, detail)


main()
