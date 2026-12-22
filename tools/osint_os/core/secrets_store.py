"""API keys in the OS keyring (libsecret) via ``secret-tool``. Values are never logged.

Every item lives under the attributes ``service=osint-os key=<name>``. Values are passed to
``secret-tool store`` on **stdin**, never on argv (argv is world-readable in /proc).

``SOURCE_KEYS`` lists the data-source keys modules may read with ``ctx.secret``. Only those
names can be written or removed through :func:`store_secret` / :func:`delete_secret` (CLI
``osint keys``, Studio); AI provider keys (``llm.<provider>``, ``osint_os.ai.providers``) are
managed by the AI gateway and are deliberately not reachable from here.
"""
from __future__ import annotations

import re
import shutil
import subprocess  # nosec B404 - argv list only, no shell

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
MAX_SECRET_BYTES = 4096
_SERVICE = "osint-os"

# name -> one-line description (shown by `osint keys list` and Studio settings).
# Keep in sync with every ctx.secret(...) name used under tools/osint_os/modules
# (tests/core/test_secrets_store.py enforces it).
SOURCE_KEYS: dict[str, str] = {
    "certspotter_api_key": "SSLMate Cert Spotter API key (optional; raises the CT-log query limit)",
    "github_token": "GitHub personal access token, no scopes needed (optional; 60/h -> 5000/h)",  # nosec B105
    "otx_api_key": "AlienVault OTX API key (optional; raises the passive-DNS rate limit)",
    "shodan_api_key": "Shodan API key (host / InternetDB lookups that need an account)",
    "urlscan_api_key": "urlscan.io API key (optional; higher search quota)",
}


def secret_allowed(module_cls: type, name: str) -> bool:
    """May ``module_cls`` read ``name`` through ``ctx.secret``?

    Declared names (``requires_secrets``, or ``optional_secrets`` if the module defines it) and
    the shared data-source keys in SOURCE_KEYS (optional keys such as ``github_token`` that only
    raise a rate limit). Never anything else, in particular never the AI provider keys
    (``llm.<provider>``)."""
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name) or name.startswith("llm."):
        return False
    declared = tuple(getattr(module_cls, "requires_secrets", ())) + tuple(
        getattr(module_cls, "optional_secrets", ()))
    return name in declared or name in SOURCE_KEYS


def _check_name(name: str) -> str:
    if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
        raise ValueError(f"invalid secret name {name!r}")
    return name


def _check_source_key(name: str) -> str:
    _check_name(name)
    if name not in SOURCE_KEYS:
        raise ValueError(f"unknown source key {name!r} (known: {', '.join(sorted(SOURCE_KEYS))})")
    return name


def _tool() -> str | None:
    return shutil.which("secret-tool")


def keyring_available() -> bool:
    """True if ``secret-tool`` is installed (the keyring may still be locked)."""
    return _tool() is not None


def lookup_secret(name: str, *, timeout: float = 10.0) -> str | None:
    _check_name(name)
    tool = _tool()
    if tool is None:
        return None
    try:
        proc = subprocess.run(  # nosec B603 - fixed argv, validated name, no shell
            [tool, "lookup", "service", _SERVICE, "key", name],
            capture_output=True, timeout=timeout, check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    value = proc.stdout.decode("utf-8", errors="replace").rstrip("\r\n")
    return value or None


def has_secret(name: str) -> bool:
    """True if a value is stored for ``name``. Never returns the value."""
    return lookup_secret(name) is not None


def store_secret(name: str, value: str, *, timeout: float = 20.0) -> None:
    """Store a data-source key. ``value`` goes to secret-tool on stdin, never argv.

    ValueError: name not in SOURCE_KEYS, or value empty / > 4096 bytes / contains a newline or
    NUL. RuntimeError: secret-tool missing or failing (its output is not echoed: it could
    contain the value)."""
    _check_source_key(name)
    if not isinstance(value, str):
        raise ValueError("secret value must be a string")
    value = value.strip()
    if not value:
        raise ValueError("secret value is empty")
    if any(c in value for c in "\r\n\0"):
        raise ValueError("secret value must be a single line")
    data = value.encode("utf-8")
    if len(data) > MAX_SECRET_BYTES:
        raise ValueError(f"secret value is longer than {MAX_SECRET_BYTES} bytes")
    tool = _tool()
    if tool is None:
        raise RuntimeError("secret-tool (libsecret-tools) is not installed; cannot store keys")
    try:
        proc = subprocess.run(  # nosec B603 - fixed argv, validated name, value on stdin, no shell
            [tool, "store", f"--label=OSINT OS: {name}", "service", _SERVICE, "key", name],
            input=data, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as e:
        raise RuntimeError("secret-tool timed out (is the keyring locked?)") from e
    except OSError as e:
        raise RuntimeError(f"secret-tool failed to start: {type(e).__name__}") from e
    if proc.returncode != 0:
        raise RuntimeError(f"secret-tool store failed (exit {proc.returncode}); "
                           "is a keyring (gnome-keyring) running and unlocked?")


def delete_secret(name: str, *, timeout: float = 20.0) -> bool:
    """Remove a data-source key. True if a value was stored (and is now gone)."""
    _check_source_key(name)
    tool = _tool()
    if tool is None:
        raise RuntimeError("secret-tool (libsecret-tools) is not installed")
    existed = has_secret(name)
    try:
        proc = subprocess.run(  # nosec B603 - fixed argv, validated name, no shell
            [tool, "clear", "service", _SERVICE, "key", name],
            capture_output=True, timeout=timeout, check=False, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as e:
        raise RuntimeError("secret-tool timed out (is the keyring locked?)") from e
    except OSError as e:
        raise RuntimeError(f"secret-tool failed to start: {type(e).__name__}") from e
    if proc.returncode != 0 and existed:
        raise RuntimeError(f"secret-tool clear failed (exit {proc.returncode})")
    return existed
