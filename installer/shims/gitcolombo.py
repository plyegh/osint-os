"""OSINT OS launcher shim for gitcolombo 0.3.0 (role 9; see installer/tools.lock.json).

Run as ``<venv>/bin/python -I gitcolombo.py gitcolombo [args...]``.

gitcolombo's ``git_clone()`` runs ``["git", "clone", url, target]`` without ``--``: a URL
beginning with ``-`` is option injection (``--upload-pack=...`` = code execution), and cloning
untrusted repositories exercises git's own attack surface. The shim replaces ``git_clone`` with
a version that only accepts ``https://`` URLs, ends options with ``--``, disables submodules,
symlinks, hooks and the file/ext transports.
"""
import os
import re
import subprocess  # nosec B404 - argv list only
import sys

import gitcolombo as gc

_URL_RE = re.compile(r"^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[A-Za-z0-9._~/%+-]*$")
_GIT_SAFE = [
    "git",
    "-c", "core.symlinks=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "protocol.allow=never",
    "-c", "protocol.https.allow=always",
    "-c", "submodule.recurse=false",
    "-c", "core.fsmonitor=false",
]


def _safe_git_clone(url: str, dest_dir: str):
    if not isinstance(url, str) or not _URL_RE.fullmatch(url):
        print(f"gitcolombo (OSINT OS): refusing to clone non-https URL {url!r}", file=sys.stderr)
        return None
    name = gc._clone_target_dir(url)
    if name in ("", ".", "..") or name.startswith("-") or "/" in name:
        print(f"gitcolombo (OSINT OS): refusing unsafe clone target {name!r}", file=sys.stderr)
        return None
    os.makedirs(dest_dir, exist_ok=True)
    target = os.path.join(dest_dir, name)
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1")
    try:
        result = subprocess.run(  # nosec B603 - fixed argv prefix, validated URL after "--"
            [*_GIT_SAFE, "clone", "--no-recurse-submodules", "--", url, target],
            check=False, capture_output=True, text=True, env=env,
        )
    except FileNotFoundError:
        print("gitcolombo (OSINT OS): 'git' binary not found", file=sys.stderr)
        return None
    if result.returncode != 0:
        return None
    return target


def _run() -> int:
    gc.git_clone = _safe_git_clone
    sys.argv = sys.argv[1:] or ["gitcolombo"]
    rc = gc.main()
    return rc if isinstance(rc, int) else 0


if __name__ == "__main__":
    sys.exit(_run())
