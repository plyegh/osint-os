"""``osint case export --format csv|graphml|stix|geojson`` (contract E3): the data of a case for other tools.

What is in it: entities and relations, what a watch no longer sees and, in csv, the changes. Never in it:
local file paths, keys, the audit log, notes of the investigator, runs and evidence files. All values are
untrusted text and are escaped for their format.
"""
from __future__ import annotations

import csv
import datetime as dt
import html
import io
import json
import math
import re
import uuid
import zipfile
from collections import Counter
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .export import new_file, output_path

if TYPE_CHECKING:
    from .case import Case

Rows = list[dict[str, Any]]

# --------------------------------------------------------------------------- common
_NOT_XML = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _clean(v: Any) -> str:
    """Text without the characters XML 1.0 cannot hold (spreadsheets stumble over the same ones)."""
    return _NOT_XML.sub("\ufffd", str(v))


def _plain(v: Any, own: str) -> Any:
    """Attributes without the paths of this computer (``path`` at any depth, the folder of the case in any
    text) and without NaN (no JSON)."""
    if isinstance(v, dict):
        return {str(k).replace(own, "[case]"): _plain(x, own) for k, x in v.items() if k != "path"}
    if isinstance(v, list):
        return [_plain(x, own) for x in v]
    if isinstance(v, float) and not math.isfinite(v):
        return None
    return v.replace(own, "[case]") if isinstance(v, str) else v


def _iso(ts: Any, *, ms: bool = False) -> str:
    try:
        d = dt.datetime.fromtimestamp(float(ts), dt.UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        d = dt.datetime.fromtimestamp(0, dt.UTC)
    return d.strftime("%Y-%m-%dT%H:%M:%S") + (f".{d.microsecond // 1000:03d}Z" if ms else "Z")


def _json(v: Any, *, indent: int | None = None) -> str:
    return json.dumps(v, ensure_ascii=False, sort_keys=True, allow_nan=False, indent=indent)


# --------------------------------------------------------------------------- csv
_FORMULA = "=+\\-@\uff1d\uff0b\uff0d\uff20"        # also the full-width forms of East Asian keyboards
# The run of blanks and quotes after the beginning or after something a program may take for a separator.
# It is consumed whether or not a formula follows, so the time stays linear.
_CELL_START = re.compile(rf"(^|[;\t\r\n])([\s\"'\ufeff\u200b]*+)([{_FORMULA}]?)")


def csv_cell(v: Any) -> str:
    """A text no spreadsheet runs as a formula. A cell that begins with ``= + - @`` (also after blanks and
    quotes), a tab or a line break gets one ``'`` in front, so ``+8210...`` becomes ``'+8210...``; remove
    it to have the value back. Inside a cell the ``'`` goes before such a sign when it follows ``;``, a tab
    or a line break, because a program with other separators would begin a new cell there; at the beginning
    of a cell, too: then there are two of them."""
    def mark(m: re.Match[str]) -> str:
        blanks = m[1] + m[2]
        first = "'" if m.start() == 0 and (m[3] or blanks[:1] in ("\t", "\r", "\n")) else ""
        inside = "'" if m[3] and (m.start() or any(c in blanks for c in ";\t\r\n")) else ""
        return f"{first}{blanks}{inside}{m[3]}"
    return _CELL_START.sub(mark, _clean(v))


def _csv(header: list[str], rows: Iterable[list[Any]]) -> bytes:
    out = io.StringIO()
    w = csv.writer(out, quoting=csv.QUOTE_ALL)
    w.writerow(map(csv_cell, header))
    # a number is no formula, and -33.8 has to stay one
    w.writerows([v if type(v) in (int, float) else csv_cell(v) for v in row] for row in rows)
    return out.getvalue().encode("utf-8-sig")       # without the mark, Excel reads Hangul as garbage


_NO_FACTS = frozenset({"evidence", "text_evidence", "text", "sources", "catalog_tools"})
MAX_FACTS = 30          # columns


def _facts(attrs: dict[str, Any]) -> dict[str, Any]:
    """The attributes a person can read in a cell: one value, or a short list of them. Links and what is
    nested deeper stay in the column with all attributes."""
    out = {}
    for k, v in attrs.items():
        for name, x in ([(f"{k}.{k2}", x) for k2, x in v.items()] if isinstance(v, dict) else [(k, v)]):
            if isinstance(x, list) and 0 < len(x) <= 20 and not any(isinstance(i, dict | list) for i in x):
                x = ", ".join(map(str, x))
            short = isinstance(x, int | float) or (isinstance(x, str) and 0 < len(x) <= 1000
                                                   and not x.startswith(("http://", "https://")))
            if short and _NO_FACTS.isdisjoint((k, name.rpartition(".")[2])):
                out[name] = str(x) if isinstance(x, bool) else x
    return out


def _gone(gone: dict[str, Any], id_: str) -> list[str]:
    g = gone.get(id_)
    return [_iso(g["since"]), g["module"]] if g else ["", ""]


def _to_csv(case: Case, entities: Rows, relations: Rows) -> bytes:
    from .watch import role_of
    gone, here = case.gone(), str(case.path)
    facts = [_facts(e["attrs"]) for e in entities]
    # a case about many things has hundreds of them: the most common ones
    count = Counter(name for f in facts for name in f)
    columns = sorted(sorted(count, key=lambda n: (-count[n], n))[:MAX_FACTS])
    changes = _plain(case.changes(limit=1_000_000), here)
    tables = {
        "entities.csv": _csv(
            ["id", "type", "value", "latitude", "longitude", "trust", "sources", "tags", "first_seen",
             "last_seen", "gone_since", "gone_according_to", *(f"fact: {n}" for n in columns), "attributes"],
            ([e["id"], e["type"], e["value"],
              *(_lat_lon(e["value"]) if e["type"] == "geo" else ("", "")), e["trust"],
              ", ".join(map(str, e["sources"])), ", ".join(map(str, e["tags"])), _iso(e["first_seen"]),
              _iso(e["last_seen"]), *_gone(gone, e["id"]), *(f.get(n, "") for n in columns),
              _json(e["attrs"])]
             for e, f in zip(entities, facts, strict=True))),
        "relations.csv": _csv(
            ["id", "source", "target", "kind", "role", "module", "time", "gone_since", "gone_according_to",
             "attributes"],
            ([r["id"], r["src"], r["dst"], r["kind"], role_of(r["attrs"]), r["source"], _iso(r["ts"]),
              *_gone(gone, r["id"]), _json(r["attrs"])] for r in relations)),
        "changes.csv": _csv(
            ["time", "watched", "kind", "item", "relation", "role", "attribute", "old", "new", "module"],
            ([_iso(c["ts"]), c["entity_id"], c["kind"], c["subject"], c["role"], c["role_detail"], c["attr"],
              *("" if v is None else v if isinstance(v, str) else _json(v) for v in (c["old"], c["new"])),
              c["module"]] for c in changes if c["attr"].rpartition(".")[2] != "path"))}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in tables.items():
            info = zipfile.ZipInfo(name)            # a fixed date: the same data is the same file
            info.compress_type, info.external_attr = zipfile.ZIP_DEFLATED, 0o600 << 16
            z.writestr(info, data)
    return buf.getvalue()


# --------------------------------------------------------------------------- graphml
def _xml(v: Any) -> str:
    return html.escape(_clean(v), quote=True).replace("\r", "&#13;")


def _to_graphml(case: Case, entities: Rows, relations: Rows) -> bytes:
    from .watch import role_of
    fields = {"node": ("label", "type", "entity_id", "trust", "sources", "tags", "first_seen", "last_seen",
                       "gone_since", "gone_according_to"),
              "edge": ("label", "role", "module", "time", "gone_since", "gone_according_to")}
    gone = case.gone()
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">']
    out += [f'<key id="{what[0]}_{f}" for="{what}" attr.name="{f}" attr.type="string"/>'
            for what, names in fields.items() for f in names]

    def data(what: str, values: list[Any]) -> str:
        return "".join(f'<data key="{what[0]}_{f}">{_xml(v)}</data>'
                       for f, v in zip(fields[what], values, strict=True) if v != "")

    out.append('<graph edgedefault="directed">')
    node = {}
    for i, e in enumerate(entities):
        node[e["id"]] = f"n{i}"         # an entity id is no valid XML name
        values = [e["value"], e["type"], e["id"], e["trust"], ", ".join(map(str, e["sources"])),
                  ", ".join(map(str, e["tags"])), _iso(e["first_seen"]), _iso(e["last_seen"]),
                  *_gone(gone, e["id"])]
        out.append(f'<node id="n{i}">{data("node", values)}</node>')
    for i, r in enumerate(relations):
        values = [r["kind"], role_of(r["attrs"]), r["source"], _iso(r["ts"]), *_gone(gone, r["id"])]
        out.append(f'<edge id="e{i}" source="{node[r["src"]]}" target="{node[r["dst"]]}">'
                   f'{data("edge", values)}</edge>')
    out.append("</graph>\n</graphml>\n")
    return "\n".join(out).encode("utf-8")


# --------------------------------------------------------------------------- stix 2.1
_SCO_SPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")      # STIX 2.1, section 2.9
_OUR_SPACE = uuid.UUID("8f0c6a53-6f0e-5d0b-9a59-3f3c1f6f7a11")      # the standard reserves the one above
# TLP:AMBER, the object the standard prescribes. A case is about people: whoever gets the file may pass it
# on inside the own organisation to those who need it, and to nobody else. GREEN and WHITE would allow
# more than the investigator has said; RED would forbid the usual import into the tool of the own team.
TLP: dict[str, Any] = {
    "type": "marking-definition", "spec_version": "2.1", "name": "TLP:AMBER",
    "id": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp", "definition": {"tlp": "amber"}}


def _sco(e: dict[str, Any]) -> tuple[dict[str, Any], tuple[str, ...]] | None:
    """(object, properties its id is made of) for the types that have an exact STIX counterpart."""
    t, v, a = e["type"], e["value"], e["attrs"]
    if t in ("ip", "netblock"):
        return {"type": "ipv6-addr" if ":" in v else "ipv4-addr", "value": v}, ("value",)
    if t in ("domain", "url", "email"):
        name = {"domain": "domain-name", "url": "url", "email": "email-addr"}[t]
        return {"type": name, "value": v}, ("value",)
    if t == "asn":
        return {"type": "autonomous-system", "number": int(v[2:])}, ("number",)
    if t == "technology":
        return {"type": "software", "name": v}, ("name",)
    if t in ("file", "image"):
        sha = a.get("sha256")
        known = isinstance(sha, str) and re.fullmatch("[0-9a-f]{64}", sha)
        hashes = {"hashes": {"SHA-256": sha}} if known else {}
        return {"type": "file", "name": v, **hashes}, ("hashes", "name")
    if t == "certificate" and (m := re.fullmatch("sha256:([0-9a-f]{64})", v)):
        return {"type": "x509-certificate", "hashes": {"SHA-256": m[1]}}, ("hashes",)
    login, site = a.get("username"), a.get("site")
    if t == "account" and isinstance(login, str) and isinstance(site, str) and login and site:
        return {"type": "user-account", "account_type": site, "account_login": login}, (
            "account_type", "account_login")
    return None


def _to_stix(case: Case, entities: Rows, relations: Rows) -> bytes:
    # The first audit entry names the case, also after a rename or an import. Two people of the same name
    # in two cases are two objects.
    seed = case.store._q("SELECT hash FROM audit ORDER BY seq LIMIT 1")
    origin = seed[0][0] if seed else case.name

    def own(kind: str, key: str) -> str:
        return f"{kind}--{uuid.uuid5(_OUR_SPACE, f'{origin}|{kind}|{key}')}"

    common = {"spec_version": "2.1", "object_marking_refs": [TLP["id"]]}
    objects: dict[str, dict[str, Any]] = {TLP["id"]: TLP}
    ref: dict[str, str] = {}
    begin: dict[str, float] = {}
    for e in entities:
        begin[e["id"]] = e["first_seen"]
        if sco := _sco({**e, "value": _clean(e["value"])}):
            obj, parts = sco
            key = {k: obj[k] for k in parts if k in obj}
            canonical = json.dumps(key, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            obj["id"] = f"{obj['type']}--{uuid.uuid5(_SCO_SPACE, canonical)}"
        else:
            if e["type"] in ("person", "organization"):
                obj = {"type": "identity", "name": _clean(e["value"]),
                       "identity_class": "individual" if e["type"] == "person" else "organization"}
            elif e["type"] == "geo":
                lat, lon = _lat_lon(e["value"])
                obj = {"type": "location", "latitude": lat, "longitude": lon}
            else:
                obj = {"type": "x-osint-entity", "entity_type": e["type"], "value": _clean(e["value"])}
            obj.update(id=own(obj["type"], e["id"]), created=_iso(e["first_seen"], ms=True),
                       modified=_iso(max(e["first_seen"], e["last_seen"]), ms=True))
        ref[e["id"]] = obj["id"]
        objects.setdefault(obj["id"], {**obj, **common})
    for r in relations:
        # the time of a relation moves with every run; "created" may not
        since = max(begin[r["src"]], begin[r["dst"]])
        oid = own("relationship", r["id"])
        objects[oid] = {**common, "type": "relationship", "id": oid,
                        "relationship_type": r["kind"].replace("_", "-"),
                        "source_ref": ref[r["src"]], "target_ref": ref[r["dst"]],
                        "created": _iso(since, ms=True), "modified": _iso(max(since, r["ts"]), ms=True)}
    body = list(objects.values())
    bundle = {"type": "bundle", "id": own("bundle", _json(body)), "objects": body}
    return (_json(bundle, indent=1) + "\n").encode("utf-8")


# --------------------------------------------------------------------------- geojson
def _lat_lon(value: str) -> tuple[float, float]:
    lat, _, lon = value.partition(",")
    return float(lat), float(lon)


def _to_geojson(case: Case, entities: Rows, relations: Rows) -> bytes:
    name = {e["id"]: e for e in entities}
    here: dict[str, Rows] = {}
    for r in relations:
        if r["kind"] == "located_at":
            src = name[r["src"]]
            here.setdefault(r["dst"], []).append({"type": src["type"], "value": _clean(src["value"])})
    features = []
    for e in entities:
        if e["type"] == "geo":
            lat, lon = _lat_lon(e["value"])
            features.append({
                "type": "Feature", "id": e["id"], "geometry": {"type": "Point", "coordinates": [lon, lat]},
                "properties": {"located_here": here.get(e["id"], []), "sources": e["sources"],
                               "first_seen": _iso(e["first_seen"]), "last_seen": _iso(e["last_seen"]),
                               "attributes": e["attrs"]}})
    return (_json({"type": "FeatureCollection", "features": features}, indent=1) + "\n").encode("utf-8")


FORMATS: dict[str, tuple[str, Callable[[Case, Rows, Rows], bytes]]] = {
    "csv": (".csv.zip", _to_csv), "graphml": (".graphml", _to_graphml), "stix": (".stix.json", _to_stix),
    "geojson": (".geojson", _to_geojson)}


def export_data(case: Case, fmt: str, out: Path) -> Path:
    if fmt not in FORMATS:
        raise ValueError(f"unknown export format {str(fmt)[:40]!r} (archive|{'|'.join(FORMATS)})")
    suffix, make = FORMATS[fmt]
    out = output_path(case, out, suffix)
    here = str(case.path)
    entities, relations = case.store.list_entities(limit=1_000_000), case.store.relations()
    for row in (*entities, *relations):
        row["attrs"] = _plain(row["attrs"], here)
    data = make(case, entities, relations)
    with new_file(out, case) as fh:
        fh.write(data)
    return out
