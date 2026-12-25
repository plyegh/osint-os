"""What a report needs, made in advance (contract P1): Jinja takes longer to read the templates than the
report itself, and so does loading every module for its title.

``_report_html.py`` and ``_report_md.py`` are what Jinja makes of ``templates/report.*.j2``. They name the
template (SHA-256) and the version of Jinja they come from; when either is another one now, the template is
read as before. ``_report_modules.py`` has the titles and levels of the modules; one that is not in it is
looked up in the registry. It also has what the media modules say, in English and Korean. After a change
of a template, a module or ``modules/media/_notes.py``: ``python -m osint_os.core.report_made``.
"""
from __future__ import annotations

import hashlib
import importlib.util
from importlib import resources
from pathlib import Path

import jinja2

_HEAD = "# ruff: noqa\n# Made by osint_os.core.report_made. Do not edit.\n"


def _made_from(fmt: str) -> str:
    source = resources.files("osint_os.core").joinpath("templates", f"report.{fmt}.j2").read_bytes()
    return f"{hashlib.sha256(source).hexdigest()} jinja2 {jinja2.__version__}"


def template(env: jinja2.Environment, fmt: str) -> jinja2.Template:
    spec = importlib.util.find_spec(f"osint_os.core._report_{fmt}")
    if spec is not None and spec.loader is not None:
        module = importlib.util.module_from_spec(spec)      # one for each report: it belongs to ``env``
        vars(module)["environment"] = env
        spec.loader.exec_module(module)
        if vars(module).get("MADE_FROM") == _made_from(fmt):
            return jinja2.Template.from_module_dict(env, vars(module), env.make_globals(None))
    return env.get_template(f"report.{fmt}.j2")


def compiled(env: jinja2.Environment, fmt: str) -> str:
    """The text of ``_report_<fmt>.py``."""
    name = f"report.{fmt}.j2"
    assert env.loader is not None  # nosec B101 - always set by report._env
    source = env.loader.get_source(env, name)[0]
    return f"{_HEAD}MADE_FROM = {_made_from(fmt)!r}\n" + env.compile(source, name, name, raw=True) + "\n"


def modules() -> str:
    """The text of ``_report_modules.py``."""
    from .registry import default_registry
    from .report import _facts
    rows = "".join(f"    {name!r}: {_facts(cls)!r},\n" for name, cls in sorted(default_registry().items()))
    out = f"{_HEAD}FACTS: dict[str, tuple[str, str, str]] = {{\n{rows}}}\n"
    from ..modules.media import _notes
    for name in ("NOTES", "SECRETS", "REASONS"):
        words = "".join(f"    {k!r}: {v!r},\n" for k, v in getattr(_notes, name).items())
        out += f"{name}: dict[str, tuple[str, str]] = {{\n{words}}}\n"
    return out


def made() -> dict[str, str]:
    """File name -> what has to be in it."""
    from .report import _env
    return {"_report_modules.py": modules(),
            **{f"_report_{fmt}.py": compiled(_env(fmt, "en"), fmt) for fmt in ("html", "md")}}


if __name__ == "__main__":
    for file, text in made().items():
        Path(__file__).with_name(file).write_text(text, encoding="utf-8")
