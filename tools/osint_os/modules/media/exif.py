"""media.exif — metadata of a local file with ``exiftool -json -n -G`` (offline, sandboxed).

The file is copied into the sandbox workdir under a fixed name (``input<ext>``) and exiftool runs
with networking disabled; no user-controlled string reaches argv. (exiftool has no ``--``
end-of-options marker — ``--TAG`` means "exclude tag" — so a constant filename is the guard.)
GPS coordinates become a ``geo`` entity (``located_at``); camera, software, authorship and
date fields are kept as attributes. The raw JSON is stored as evidence.
Two integrity hints are raised to the entity and the log: ``ai_generated`` (the file itself
declares it: C2PA / IPTC digital source type or generator parameters — absence proves nothing,
and the C2PA signature is not verified) and ``type_mismatch`` (extension vs. real format).
"""

from __future__ import annotations

import asyncio
import json
import math
from collections.abc import AsyncIterator
from typing import Any

from ...core.detect import mask_all
from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import clip, mk, opt_int, rel, warn
from ._files import input_path, read_all, safe_suffix
from .sun import parse_when

DEFAULT_MAX = 512 * 1024**2
KEEP = (
    "FileType",
    "MIMEType",
    "ImageWidth",
    "ImageHeight",
    "Make",
    "Model",
    "LensModel",
    "Software",
    "SerialNumber",
    "BodySerialNumber",
    "InternalSerialNumber",
    "LensSerialNumber",
    "CameraSerialNumber",
    "DateTimeOriginal",
    "CreateDate",
    "ModifyDate",
    "OffsetTimeOriginal",
    "GPSDateTime",
    "GPSAltitude",
    "GPSImgDirection",
    "Artist",
    "Author",
    "Creator",
    "Copyright",
    "OwnerName",
    "CameraOwnerName",
    "HostComputer",
    "CreatorTool",
    "Producer",
    "Company",
    "LastModifiedBy",
    "Title",
    "Description",
    "ImageDescription",
    "UserComment",
    "ImageUniqueID",
    "DocumentID",
    "OriginalDocumentID",
    "Duration",
    "XMPToolkit",
    "Orientation",
)


def _num(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        f = float(v)
    elif isinstance(v, str):
        try:
            f = float(v.strip())
        except ValueError:
            return None
    else:
        return None
    return f if math.isfinite(f) else None


def extract_gps(tags: dict[str, Any]) -> tuple[float, float] | None:
    lat, lon = _num(tags.get("Composite:GPSLatitude")), _num(tags.get("Composite:GPSLongitude"))
    if lat is None or lon is None:
        lat, lon = _num(tags.get("EXIF:GPSLatitude")), _num(tags.get("EXIF:GPSLongitude"))
        if lat is not None and lon is not None:
            if str(tags.get("EXIF:GPSLatitudeRef", "")).upper().startswith("S"):
                lat = -abs(lat)
            if str(tags.get("EXIF:GPSLongitudeRef", "")).upper().startswith("W"):
                lon = -abs(lon)
    if lat is None or lon is None:
        lat, lon = _num(tags.get("XMP:GPSLatitude")), _num(tags.get("XMP:GPSLongitude"))
    if lat is None or lon is None or not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    return lat, lon


_AI_SOURCE = ("trainedalgorithmicmedia", "compositewithtrainedalgorithmicmedia")
_EXT_ALIASES = {"jpeg": "jpg", "jpe": "jpg", "mpo": "jpg", "tiff": "tif", "heif": "heic"}
# Only extensions with one well-known format: .log, .bin or .docx would raise false alarms.
_CHECKED_EXT = frozenset({"jpg", "png", "gif", "webp", "bmp", "tif", "heic", "avif", "pdf", "mp3", "wav"})


def _strings(v: Any) -> list[str]:
    return [x for x in (v if isinstance(v, list) else [v])[:100] if isinstance(x, str)]


def ai_declaration(tags: dict[str, Any]) -> dict[str, Any] | None:
    """What the file says about being AI-generated, or None if it says nothing."""
    source = tool = basis = None
    c2pa = False
    for full, v in list(tags.items())[:5000]:
        if not isinstance(full, str):
            continue
        group, _, key = full.partition(":")
        c2pa = c2pa or group == "JUMBF"
        if key.endswith("DigitalSourceType"):
            for x in _strings(v):
                kind = x.rstrip("/").rsplit("/", 1)[-1]
                if kind.lower() in _AI_SOURCE:
                    source, basis = kind, basis or ("C2PA" if group == "JUMBF" else "IPTC")
        elif group == "JUMBF" and key.endswith(("SoftwareAgentName", "SoftwareAgent", "GeneratorInfoName")):
            tool = tool or next((clip(x, 100) for x in _strings(v) if x.strip()), None)
        elif group == "PNG" and key == "Parameters" and any("Steps:" in x for x in _strings(v)):
            source, basis = source or "generator parameters", basis or "PNG parameters"
    if source is None:
        return None
    return {"source_type": clip(source, 80), "tool": tool, "basis": basis, "signature_verified": False}


def type_mismatch(tags: dict[str, Any], suffix: str) -> str | None:
    real = str(tags.get("File:FileTypeExtension") or "").lower().lstrip(".")
    named = suffix.lower().lstrip(".")
    want = _EXT_ALIASES.get(named, named)
    if not real or want not in _CHECKED_EXT or _EXT_ALIASES.get(real, real) == want:
        return None
    return f"named .{named} but the content is {clip(tags.get('File:FileType', real), 20)}"


def summarize(tags: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for full, v in list(tags.items())[:5000]:
        if not isinstance(full, str) or isinstance(v, (dict, list)):
            continue
        short = full.split(":", 1)[-1]
        if short in KEEP and short not in out:
            out[short] = v if isinstance(v, (int, float)) and not isinstance(v, bool) else clip(v, 500)
    return out


def _taken(meta: dict[str, Any]) -> dict[str, str]:
    """Capture time for the position: ``time`` when its zone is known, else ``taken`` as the camera wrote it.
    Such a time is no moment, but its date holds at the place of the photo (media.sun uses it)."""
    when, zone = meta.get("DateTimeOriginal"), meta.get("OffsetTimeOriginal")
    if not isinstance(when, str):
        return {}
    for text in (f"{when.strip()}{zone.strip()}" if isinstance(zone, str) else "", when.strip()):
        if got := parse_when(text):
            return {"time" if got[1] else "taken": text}
    return {}


class Exif(Module):
    name = "media.exif"
    title = "EXIF / file metadata (exiftool)"
    title_ko = "EXIF / 파일 메타데이터 (exiftool)"
    description = "Camera, software, author, dates and GPS position from a local file's metadata (exiftool)."
    description_ko = "파일의 메타데이터에서 카메라, 소프트웨어, 작성자, 날짜, GPS 위치를 읽어요(exiftool)."
    category = "media"
    input_types = frozenset({"file", "image"})
    output_types = frozenset({"geo"})
    level = "passive"
    hosts = ()
    requires_bins = ("exiftool",)
    timeout = 120.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        max_bytes = opt_int(ctx, n, "max_bytes", DEFAULT_MAX, 1, 4 * 1024**3)
        path, _ = input_path(entity, max_bytes)
        data = await asyncio.to_thread(read_all, path, max_bytes)
        fname = "input" + safe_suffix(path)
        res = await ctx.run_bin(
            ["exiftool", "-json", "-n", "-G", "-api", "largefilesupport=1", fname],
            timeout=90.0,
            network=False,
            workdir_files={fname: data},
        )
        if res.timed_out:
            raise ModuleError("exiftool timed out", code="timeout")
        if not res.stdout.strip():
            raise ModuleError(f"exiftool produced no output (exit {res.returncode})")
        if len(res.stdout) > 20_000_000:
            raise ModuleError("exiftool output too large")
        try:
            parsed = json.loads(res.stdout)
        except (ValueError, RecursionError) as e:
            raise ModuleError("exiftool output is not valid JSON") from e
        if not isinstance(parsed, list) or not parsed or not isinstance(parsed[0], dict):
            raise ModuleError("unexpected exiftool output shape")
        tags = parsed[0]
        ev = await ctx.save_evidence(
            res.stdout, content_type="application/json", note=f"{n}: exiftool -json", entity_ids=[entity.id]
        )
        yield ev
        if tags.get("ExifTool:Error"):
            yield warn(f"exiftool: {clip(tags['ExifTool:Error'], 200)}")
        meta = mask_all(summarize(tags))
        gps = extract_gps(tags)
        ai = ai_declaration(tags)
        mismatch = type_mismatch(tags, safe_suffix(path))
        if ai:
            yield warn("this file declares itself AI-generated "
                       f"({ai['tool'] or 'unknown tool'}, {ai['basis']})")
        if mismatch:
            yield warn(f"file type mismatch: {mismatch}")
        upd = mk(entity.type, entity.value, n, evidence=ev.sha256, exif=meta or None, has_gps=gps is not None,
                 ai_generated=ai, type_mismatch=mismatch)
        if upd:
            yield upd
        if gps:
            lat, lon = gps
            g = mk(
                "geo",
                f"{lat:.6f},{lon:.6f}",
                n,
                evidence=ev.sha256,
                source="exif",
                altitude=meta.get("GPSAltitude"),
                gps_time=meta.get("GPSDateTime"),
                **_taken(meta),
                suspect=True if (abs(lat) < 1e-6 and abs(lon) < 1e-6) else None,
            )
            if g:
                yield g
                yield rel(entity, g, "located_at", n, via="exif")
