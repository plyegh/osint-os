"""Case reports (HTML, Markdown, JSON). Every collected string is untrusted:

* HTML: Jinja2 autoescape, self-contained (inline CSS, no JS, no external resources, strict CSP,
  no hyperlinks built from collected data).
* Markdown: every expression is rendered through ``finalize`` as an inline code span (with
  ``|`` escaped for tables), so collected text cannot create links, images, HTML or headings.
  Only template-authored strings marked with ``MdSafe`` bypass this.
"""
from __future__ import annotations

import datetime as dt
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import TYPE_CHECKING, Any

import jinja2

from .. import __version__
from .fsutil import write_private

if TYPE_CHECKING:
    from .case import Case

FORMATS = {"html": "html", "md": "md", "json": "json"}
_CTRL_RE = re.compile("[" + re.escape("".join(map(chr, [*range(0x20), 0x7F, 0x2028, 0x2029]))) + "]+")
_MAX_CELL = 500


class MdSafe(str):
    """A template-authored string that must not be code-spanned."""


def iso(ts: Any) -> str:
    try:
        return dt.datetime.fromtimestamp(float(ts), dt.UTC).strftime("%Y-%m-%d %H:%M:%SZ")
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def md_code(value: Any) -> str:
    """Render any value as an inert Markdown inline code span."""
    if isinstance(value, MdSafe):
        return str(value)
    if value is None:
        return ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    s = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)
    s = _CTRL_RE.sub(" ", s)
    if len(s) > _MAX_CELL:
        s = s[:_MAX_CELL] + "…"
    s = s.replace("|", "\\|")
    if not s.strip():
        return ""
    longest = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence = "`" * (longest + 1)
    return f"{fence} {s} {fence}"


def _env(fmt: str) -> jinja2.Environment:
    loader = jinja2.PackageLoader("osint_os.core", "templates")
    if fmt == "html":
        env = jinja2.Environment(loader=loader, autoescape=True, undefined=jinja2.StrictUndefined)
    else:
        # Markdown: autoescape is meaningless; finalize code-spans every expression instead.
        env = jinja2.Environment(loader=loader, autoescape=False,  # nosec B701 - md_code finalize
                                 finalize=md_code, undefined=jinja2.StrictUndefined)
    env.filters["iso"] = lambda ts: MdSafe(iso(ts)) if fmt == "md" else iso(ts)
    env.filters["tojson_pretty"] = lambda v: json.dumps(v, ensure_ascii=False, indent=2, sort_keys=True)
    env.filters["details"] = lambda t: "  ".join(f"{k}={v}" for k, v in sorted(t.items())
                                                 if k not in ("ts", "kind") and v)
    env.filters["truncate_str"] = lambda v, n=_MAX_CELL: (str(v)[:n] + "…") if len(str(v)) > n else str(v)
    return env


def report_data(case: Case) -> dict[str, Any]:
    ok, msg = case.verify_audit()
    entities = case.entities(limit=1_000_000)
    by_type: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in entities:
        by_type[e["type"]].append(e)
    audit_rows = case.store.count("audit")
    s = case.settings
    return {
        "case": {"name": case.name, "description": s["description"], "created": s["created"],
                 "allow_external_llm": s["allow_external_llm"]},
        "scope": s["scope"],
        "counts": {"entities": len(entities), "relations": case.store.count("relations"),
                   "evidence": case.store.count("evidence"), "runs": case.store.count("runs"),
                   "audit_entries": audit_rows},
        "entities_by_type": dict(sorted(by_type.items())),
        "relations": case.relations(),
        "evidence": case.evidence(),
        "timeline": case.timeline(),
        "audit": {"ok": ok, "message": msg, "entries": audit_rows},
        "generated": {"at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
                      "engine": f"osint-os {__version__}",
                      "note": "All collected values are untrusted data from third parties."},
    }


def render(case: Case, fmt: str) -> bytes:
    if fmt not in FORMATS:
        raise ValueError(f"unknown report format {fmt!r} (html|md|json)")
    data = report_data(case)
    if fmt == "json":
        return (json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    tpl = _env(fmt).get_template(f"report.{fmt}.j2")
    return tpl.render(**data, MdSafe=MdSafe).encode("utf-8")


def write_report(case: Case, fmt: str, out: Path | None) -> Path:
    body = render(case, fmt)
    if out is None:
        stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
        out = case.path / "reports" / f"{case.name}-{stamp}.{FORMATS[fmt]}"
    out = Path(out)
    write_private(out, body)
    return out
