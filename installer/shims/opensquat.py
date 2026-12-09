"""OSINT OS launcher shim for openSquat 2.3.1 (role 9; see installer/tools.lock.json).

Run as ``<venv>/bin/python -I opensquat.py opensquat [args...]`` by /usr/local/bin/opensquat.

* openSquat calls ``check_update.CheckUpdate().main()`` unconditionally at the end of every run,
  which fetches https://feeds.opensquat.com/latest_version.txt with an ``openSquat-<ver>``
  User-Agent (phone-home: leaks usage + IP). There is no flag to disable it, so it is patched
  out here. Updates come only through OSINT OS releases (tools.lock.json).
* ``--portcheck`` actively connects to ports of candidate domains: refused (OSINT OS is passive
  by default; use the engine's active gate instead).
"""
import sys

import opensquat.check_update as _cu

_cu.CheckUpdate.check = lambda self: False  # type: ignore[method-assign]
_cu.CheckUpdate.main = lambda self: None  # type: ignore[method-assign]

_REFUSED = {"--portcheck"}


def _run() -> int:
    argv = sys.argv[1:] or ["opensquat"]
    for arg in argv[1:]:
        if arg.split("=", 1)[0] in _REFUSED:
            print(f"opensquat (OSINT OS): {arg} is disabled (active scanning)", file=sys.stderr)
            return 3
    from opensquat.cli import main

    sys.argv = argv
    rc = main()
    return rc if isinstance(rc, int) else 0


if __name__ == "__main__":
    sys.exit(_run())
