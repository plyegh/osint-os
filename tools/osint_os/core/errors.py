"""Engine exceptions (re-exported by osint_os.api)."""
from __future__ import annotations


class CaseNotFound(LookupError):
    """No case with that name under the cases root."""


class InvalidCaseName(ValueError):
    """Case names must match ^[a-z0-9][a-z0-9._-]{0,63}$."""


class SandboxUnavailable(RuntimeError):
    """bubblewrap is missing and OSINT_DEV_NO_SANDBOX=1 is not set."""
