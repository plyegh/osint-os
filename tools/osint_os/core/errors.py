"""Engine exceptions (re-exported by osint_os.api)."""
from __future__ import annotations


class CaseNotFound(LookupError):
    """No case with that name under the cases root."""


class CaseDamaged(RuntimeError):
    """The case database cannot be read (not a database, emptied, or broken pages). Never
    for a full disk or a missing permission: people restore an older copy when they read "damaged"."""


class CaseUnavailable(RuntimeError):
    """The case cannot be opened or changed now: disk full, no permission, read-only. Nothing is damaged."""
    code = "case_unavailable"


class CaseBusy(RuntimeError):
    """A run is going on, or another program is writing: an item or a case cannot be removed now."""
    code = "run_active"


class SensitiveInput(ValueError):
    """The input holds an identity or payment number: it runs only with a type chosen by a human."""


class InvalidCaseName(ValueError):
    """Case names must match ^[a-z0-9][a-z0-9._-]{0,63}$."""


class SandboxUnavailable(RuntimeError):
    """bubblewrap is missing and OSINT_DEV_NO_SANDBOX=1 is not set."""


class MaskTimeout(RuntimeError):
    """Hiding took too long. Nothing was written: a file with a part of the names in it would be worse."""
    code = "mask_timeout"
