"""OSINT OS launcher shim for gitcolombo 0.3.0 (role 9; see installer/tools.lock.json).

Run as ``<venv>/bin/python -I gitcolombo.py gitcolombo [args...]``.

gitcolombo's ``git_clone()`` runs ``["git", "clone", url, target]`` without ``--``: a URL
beginning with ``-`` is option injection (``--upload-pack=...`` = code execution), and cloning
untrusted repositories exercises git's own attack surface. The shim replaces ``git_clone`` with
a version that only accepts ``https://`` URLs to public host names, ends options with ``--``,
disables submodules, symlinks, hooks, redirects and the file/ext transports, and ignores the
user's and the system's git configuration (no ``insteadOf`` rewrites, credential helpers or
proxies from ``~/.gitconfig``; no credential prompts).

Host check (review L-9): IP literals in any form, single-label and local names are refused, and
every address the name resolves to must be globally routable. git resolves again on its own, so
this is a best-effort guard (DNS rebinding remains possible); the sandbox and the firewall's LAN
deny are the hard boundary.
"""
import ipaddress
import os
import re
import shutil
import socket
import subprocess  # nosec B404 - argv list only
import sys
import tempfile

import gitcolombo as gc

_URL_RE = re.compile(r"^https://([A-Za-z0-9.-]+)(:[0-9]{1,5})?/[A-Za-z0-9._~/%+-]*$")
_LOCAL_SUFFIXES = (".localhost", ".local", ".localdomain", ".internal", ".lan", ".home.arpa",
                   ".intranet", ".private", ".onion")
_GIT_SAFE = [
    "git",
    "-c", "core.symlinks=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "protocol.allow=never",
    "-c", "protocol.https.allow=always",
    "-c", "submodule.recurse=false",
    "-c", "core.fsmonitor=false",
    "-c", "credential.helper=",
    "-c", "http.followRedirects=false",
]


def _public(ip) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        for emb in (ip.ipv4_mapped, ip.sixtofour, ip.teredo[1] if ip.teredo else None):
            if emb is not None and not _public(emb):
                return False
        if ip in ipaddress.ip_network("64:ff9b::/96"):
            return _public(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    return ip.is_global and not (ip.is_multicast or ip.is_unspecified or ip.is_reserved)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        pass
    try:
        socket.inet_aton(host)              # legacy forms: 2130706433, 0x7f.1, 127.1
        return True
    except OSError:
        return False


def _host_ok(host: str, resolve=socket.getaddrinfo) -> bool:
    h = host.lower().rstrip(".")
    if not h or _is_ip_literal(h) or "." not in h or h == "localhost" or h.endswith(_LOCAL_SUFFIXES):
        return False
    try:
        infos = resolve(h, 443, type=socket.SOCK_STREAM)
    except OSError:
        return False
    addrs = {str(i[4][0]).split("%")[0] for i in infos}
    try:
        return bool(addrs) and all(_public(ipaddress.ip_address(a)) for a in addrs)
    except ValueError:
        return False


def _safe_git_clone(url: str, dest_dir: str):
    m = _URL_RE.fullmatch(url) if isinstance(url, str) else None
    if m is None:
        print(f"gitcolombo (OSINT OS): refusing to clone non-https URL {url!r}", file=sys.stderr)
        return None
    if not _host_ok(m.group(1)):
        print(f"gitcolombo (OSINT OS): refusing non-public host {m.group(1)!r}", file=sys.stderr)
        return None
    name = gc._clone_target_dir(url)
    if name in ("", ".", "..") or name.startswith("-") or "/" in name:
        print(f"gitcolombo (OSINT OS): refusing unsafe clone target {name!r}", file=sys.stderr)
        return None
    os.makedirs(dest_dir, exist_ok=True)
    target = os.path.join(dest_dir, name)
    home = tempfile.mkdtemp(prefix="gitcolombo-home-")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "SSH_"))}
    env.update(HOME=home, XDG_CONFIG_HOME=home, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
               GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="/bin/false", SSH_ASKPASS="/bin/false")
    try:
        result = subprocess.run(  # nosec B603 - fixed argv prefix, validated URL after "--"
            [*_GIT_SAFE, "clone", "--no-recurse-submodules", "--", url, target],
            check=False, capture_output=True, text=True, env=env,
        )
    except FileNotFoundError:
        print("gitcolombo (OSINT OS): 'git' binary not found", file=sys.stderr)
        return None
    finally:
        shutil.rmtree(home, ignore_errors=True)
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
