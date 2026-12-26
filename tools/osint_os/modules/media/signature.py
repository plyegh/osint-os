"""media.signature — checks the C2PA signature (Content Credentials) inside a local file (offline, sandboxed).

``osint-c2pa`` (c2pa-python, see ``_c2pa_tool.py``) verifies it in the sandbox without network. No remote
manifest, OCSP answer or certificate is ever fetched. Four results (attribute ``c2pa.result``):

* ``valid``: the content is what was signed, and the signer is on the shipped list of the C2PA conformance
  programme (``c2pa_trust/``, pinned, its date is shown). Says who signed, not that the scene is true.
* ``unknown_signer``: signed and unchanged, but nobody vouches for the name in it (``reason``).
* ``altered``: content or signature do not fit together any more.
* ``none``: no signature. Proves nothing.

A signature that cannot be read at all is an error, never one of these. Time stamps of the older claims
(C2PA 1.x) are accepted by the library whoever issued them, so ``time_confirmed`` is false for those.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import AsyncIterator, Mapping
from pathlib import Path
from typing import Any

from ...core.detect import mask_all
from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import as_dict, clip, mk, opt_int, tool_failed, warn
from ._files import input_path, read_all
from ._notes import REASONS, say

DEFAULT_MAX = 512 * 1024**2
TRUST_DIR = Path(__file__).with_name("c2pa_trust")
#: Failures that say something about the signer or the time, not about the content.
_ABOUT_SIGNER = ("signingCredential.", "claimSignature.outsideValidity", "timeStamp.", "cawg.")


def trust_lists(root: Path = TRUST_DIR) -> tuple[bytes, bytes, str]:
    """(signers, time stamp issuers, date) as shipped. A file that is not the pinned one counts as missing:
    every signer is unknown then."""
    try:
        source = json.loads((root / "source.json").read_bytes())
        out = []
        for name in ("signers.pem", "time_stamps.pem"):
            data = (root / name).read_bytes()
            if hashlib.sha256(data).hexdigest() != source["files"][name]["sha256"]:
                return b"", b"", ""
            out.append(data)
        return out[0], out[1], str(source["retrieved"])
    except (OSError, ValueError, KeyError, TypeError):
        return b"", b"", ""


def verdict(r: Mapping[str, Any], listed: bool = True) -> tuple[str, str]:
    """(result, reason) from the codes of the library. ``valid`` needs every proof; anything that is wrong
    with more than the signer is ``altered``."""
    good, bad = set(r.get("success") or ()), set(r.get("failure") or ())
    if any(not c.startswith(_ABOUT_SIGNER) for c in bad):
        return "altered", ""
    if "claimSignature.validated" not in good:
        raise ModuleError("the signature could not be checked")
    if "signingCredential.trusted" in good and "claimSignature.insideValidity" in good and not any(
            not c.startswith("cawg.") for c in bad):
        return "valid", ""
    if any("revoked" in c for c in bad):
        return "unknown_signer", "revoked"
    if "claimSignature.insideValidity" not in good or bad & {"signingCredential.expired",
                                                            "claimSignature.outsideValidity"}:
        return "unknown_signer", "expired"
    if "signingCredential.invalid" in bad:
        return "unknown_signer", "invalid"
    return "unknown_signer", "not_listed" if listed else "no_list"


def _str(r: Mapping[str, Any], key: str, limit: int = 200) -> str | None:
    v = r.get(key)
    return clip(v, limit).strip() or None if isinstance(v, str) else None


def _names(r: Mapping[str, Any], key: str) -> list[str]:
    v = r.get(key)
    return [clip(x, 200) for x in v[:60] if isinstance(x, str)] if isinstance(v, list) else []


def _source_kinds(r: Mapping[str, Any]) -> list[str]:
    return [x.rstrip("/").rsplit("/", 1)[-1] for x in _names(r, "source_types")]


class Signature(Module):
    name = "media.signature"
    title = "Signature of a picture or video (C2PA)"
    title_ko = "사진·동영상 서명 (C2PA)"
    description = ("Checks the C2PA signature (Content Credentials) in a local file: who signed it and "
                   "whether it was changed since. Nothing is fetched.")
    description_ko = ("파일에 든 C2PA 서명(콘텐츠 자격 증명)을 검사해 "
                      "누가 서명했고 그 뒤에 바뀌었는지 확인합니다. 인터넷은 쓰지 않습니다.")
    category = "media"
    input_types = frozenset({"file", "image"})
    output_types = frozenset()
    level = "passive"
    hosts = ()
    requires_bins = ("osint-c2pa",)
    timeout = 120.0
    catalog_refs = ()

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        max_bytes = opt_int(ctx, n, "max_bytes", DEFAULT_MAX, 1, 4 * 1024**3)
        path, _ = input_path(entity, max_bytes)
        data = await asyncio.to_thread(read_all, path, max_bytes)
        signers, stamps, date = trust_lists()
        res = await ctx.run_bin(
            ["osint-c2pa", "input", "signers.pem", "stamps.pem"], timeout=100.0, network=False,
            workdir_files={"input": data, "signers.pem": signers, "stamps.pem": stamps})
        if res.timed_out or res.returncode != 0:
            raise tool_failed("osint-c2pa", res)
        try:
            r = as_dict(json.loads(res.stdout[:1_000_000]))
        except (ValueError, RecursionError) as e:
            raise ModuleError("osint-c2pa gave no usable answer") from e
        if r.get("found") is not True:
            for f in self._without(entity, r):
                yield f
            return
        r = as_dict(mask_all(r))
        result, reason = verdict(r, bool(signers))
        ev = await ctx.save_evidence(res.stdout, content_type="application/json",
                                     note=f"{n}: answer of c2pa-python", entity_ids=[entity.id])
        yield ev
        signer = _str(r, "issuer") or _str(r, "common_name") or "?"
        version = _str(r, "tool_version", 40)
        tool = " ".join(x for x in (_str(r, "tool") or _str(r, "generator"), version) if x) or None
        time = _str(r, "time", 40)
        confirmed = r.get("claim_version") == 2 and "timeStamp.trusted" in _names(r, "success")
        if not signers:
            yield warn("the list of known C2PA signers is missing or damaged", "list_missing")
        yield say(f"c2pa_{result}", warning=result != "valid", signer=signer, tool=tool or "?",
                  reason=REASONS[reason][0] if reason else "", date=date or "-")
        if time and not confirmed:
            yield say("c2pa_time")
        older = _names(r, "older_failure")
        broken = [c for c in older if c != "signingCredential.untrusted"]
        if broken:
            yield say("c2pa_older", warning=True, codes=", ".join(broken[:5]))
        uncovered = any(c.endswith(".additionalExclusionsPresent") for c in _names(r, "informational"))
        if uncovered:
            yield say("c2pa_uncovered", warning=True)
        known = {"result": result, "reason": reason, "signer": signer, "common_name": _str(r, "common_name"),
                 "tool": tool, "time": time, "time_confirmed": confirmed if time else None,
                 "title": _str(r, "title"), "actions": _names(r, "actions"), "source_types": _source_kinds(r),
                 "failures": _names(r, "failure"), "older_failures": older, "uncovered": uncovered or None,
                 "list_date": date}
        upd = mk(entity.type, entity.value, n, evidence=ev.sha256,
                 c2pa={k: v for k, v in known.items() if v not in (None, "", [])})
        if upd:
            yield upd

    def _without(self, entity: Entity, r: Mapping[str, Any]) -> list[Finding]:
        """The file holds no signature we could check."""
        if r.get("found") is False:
            host = _str(r, "remote", 253)
            out: list[Finding] = [say("c2pa_none")]
            if host is not None or "remote" in r:
                out.insert(0, say("c2pa_remote", host=host or "?"))
            upd = mk(entity.type, entity.value, self.name,
                     c2pa={"result": "none", **({"remote": host} if host else {})})
            return out + ([upd] if upd else [])
        said = _str(r, "error") or "unknown error"
        if said.startswith("NotSupported"):
            return [say("c2pa_unsupported")]
        if "prerelease" in said:
            return [say("c2pa_draft", warning=True)]
        raise ModuleError(f"not checked: the file, or a signature in it, is damaged ({said})",
                          code="bad_input")
