"""OSINT OS launcher shim for MetaDetective 2.0.6 (role 9; see installer/tools.lock.json).

Run as ``<venv>/bin/python -I metadetective.py metadetective [args...]``.

MetaDetective runs ``subprocess.run(["exiftool", file_path])`` without an end-of-options
marker, so a crafted file name starting with ``-`` (e.g. inside a downloaded archive) becomes
an exiftool option (argument injection). This shim gives the module a ``subprocess`` facade
that inserts ``--`` before the file argument of every exiftool call.
"""
import subprocess as _subprocess  # nosec B404 - argv lists only
import sys
import types


def _safe_run(args, *a, **kw):  # mirrors subprocess.run
    if (isinstance(args, (list, tuple)) and len(args) == 2 and args[0] == "exiftool"
            and args[1] != "-ver"):
        args = ["exiftool", "--", args[1]]
    return _subprocess.run(args, *a, **kw)  # noqa: PLW1510  # nosec B603 - caller passes check


def _run() -> int:
    import MetaDetective.MetaDetective as md

    facade = types.SimpleNamespace(**{k: getattr(_subprocess, k) for k in dir(_subprocess)
                                      if not k.startswith("__")})
    facade.run = _safe_run
    md.subprocess = facade
    sys.argv = sys.argv[1:] or ["metadetective"]
    rc = md.main()
    return rc if isinstance(rc, int) else 0


if __name__ == "__main__":
    sys.exit(_run())
