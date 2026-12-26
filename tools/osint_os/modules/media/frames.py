"""media.frames — still pictures out of a local video (offline, sandboxed).

``ffmpeg`` runs without network, with the demuxer chosen by the first bytes of the file (never
by its name) and the decoders limited to ``DECODERS``. Two passes: small grey samples of the key frames find
the changes of scene; then only the chosen frames are decoded in full. A video with few key frames is
sampled from all its frames instead.

12 frames by default (``frames``, at most 40): the first one, the strongest changes of scene, and the rest
evenly spread. Each is a JPEG in the evidence store and an ``image`` item ``<video> @ 00:01:23.456`` with
``role: video_frame``, ``derived_from`` the video. Times count from the start of the video, not of the day.
"""

from __future__ import annotations

import asyncio
import math
import re
from collections.abc import AsyncIterator, Sequence
from statistics import median
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import BinResult, Context, Module, ModuleError
from ._common import mk, opt_int, rel, warn
from ._files import input_path, read_all
from ._notes import say
from ._picture import DHASH_SCALE, HEIGHT, WIDTH, alike, container, dhash, known_pictures, one_at_a_time

DEFAULT_MAX = 512 * 1024**2
DEFAULT_FRAMES, MAX_FRAMES = 12, 40
MAX_PIXELS = 40_000_000         # one frame; 8K video has 33 million
LARGE_VIDEO = 128 << 20         # memory of the decoder above which videos and large pictures take turns
MAX_SAMPLES = 1500
MIN_STEP = 0.2                  # seconds between two samples
SIDE = 32                       # a sample is 32x32 grey
CUT = 0.08                      # mean difference (0 to 1) of two samples that can be a change of scene ...
CUT_RATIO = 2.5                 # ... if it is this many times the usual difference: not a moving camera
EDGE = 2560                     # longest edge of a saved frame
#: decoders of ffmpeg that may be opened, whatever the file asks for
DECODERS = ("h264,hevc,av1,libdav1d,vp8,vp9,mpeg4,mpeg1video,mpeg2video,mjpeg,h263,msmpeg4,wmv2,wmv3,vc1,"
            "prores")
# Nothing that ffmpeg says about its input is read: titles and languages of a file can hold line breaks and
# imitate every line. ``-loglevel quiet`` keeps them out; what is read comes from two writers that get numbers
# only. The filter prints the time of each picture that goes through (all metadata is deleted before), the
# muxer ``framecrc`` a head with the size and one line per packet.
_TELL_TIME = (r"metadata=mode=delete,metadata=mode=add:key=osint:value=1,"
              r"metadata=mode=print:key=osint:direct=1:file=pipe\\:2")
_TIME = re.compile(rb"frame:(\d{1,9}) +pts:\S{1,24} +pts_time:"
                   rb"(-?\d{1,12}(?:\.\d{1,9})?(?:e[+-]\d\d)?|\w{1,8})\nosint=1\n")
_HEAD = re.compile(rb"#(tb|codec_id|dimensions) 0: ([\w./-]{1,40})\n")
_PACKET = re.compile(rb"^0, *-?\d{1,20}, *(-?\d{1,18}), *(\d{1,12}),", re.MULTILINE)


def time_code(seconds: float) -> str:
    ms = round(max(0.0, seconds) * 1000)
    return f"{ms // 3_600_000:02d}:{ms // 60_000 % 60:02d}:{ms // 1000 % 60:02d}.{ms % 1000:03d}"


def times(told: bytes, count: int) -> list[float]:
    """Seconds of the first ``count`` pictures from what the filter printed (``_TELL_TIME``). It is read up to
    the first thing that does not belong there."""
    out: list[float] = []
    pos = 0
    while len(out) < count and (m := _TIME.match(told, pos)) and int(m[1]) == len(out):
        try:
            seconds = float(m[2])
        except ValueError:              # NOPTS
            seconds = 0.0
        out.append(seconds if math.isfinite(seconds) else 0.0)
        pos = m.end()
    return out


def track(listing: bytes) -> dict[str, Any] | None:
    """Size, codec and duration from the list of packets that the muxer ``framecrc`` wrote."""
    head = dict(_HEAD.findall(listing[:4000]))
    size = re.fullmatch(rb"(\d{1,6})x(\d{1,6})", head.get(b"dimensions", b""))
    base = re.fullmatch(rb"(\d{1,10})/(\d{1,10})", head.get(b"tb", b""))
    if not size or not base or not int(base[2]):
        return None
    ends = [int(pts) + int(length) for pts, length in _PACKET.findall(listing)]
    seconds = max(ends, default=0) * int(base[1]) / int(base[2])
    return {"width": int(size[1]), "height": int(size[2]),
            "codec": head.get(b"codec_id", b"").decode("ascii", "replace"),
            "duration": round(seconds, 3) if 0 < seconds < 1e8 else None}


def choose(samples: Sequence[bytes], at: Sequence[float], want: int) -> list[int]:
    """Indexes of the samples to keep: the first, the strongest changes of scene, the rest evenly spread."""
    n = min(len(samples), len(at))
    if n <= want:
        return list(range(n))
    full = 255 * SIDE * SIDE
    diff = [0.0] + [sum(abs(a - b) for a, b in zip(samples[i - 1], samples[i], strict=True)) / full
                    for i in range(1, n)]
    usual = median(diff[1:])
    cuts = [i for i in range(1, n) if diff[i] >= max(CUT, CUT_RATIO * usual)]
    kept = sorted({0, *sorted(cuts, key=lambda i: -diff[i])[:want - 1]})
    # the rest goes evenly into the scenes, always one more into the scene with the longest steps
    ends = [*kept[1:], n]
    span = [max(0.0, at[min(e, n - 1)] - at[k]) for k, e in zip(kept, ends, strict=True)]
    more = [0] * len(kept)
    for _ in range(want - len(kept)):
        more[max(range(len(kept)), key=lambda s: span[s] / (more[s] + 1))] += 1
    out = set(kept)
    for k, e, length, m in zip(kept, ends, span, more, strict=True):
        for j in range(1, m + 1):
            free = [i for i in range(k + 1, e) if i not in out]
            if free:
                out.add(min(free, key=lambda i: abs(at[i] - at[k] - length * j / (m + 1))))
    return sorted(out)


def split_jpegs(data: bytes) -> list[bytes]:
    """The complete pictures of a row of JPEGs written by our own ffmpeg (no embedded previews)."""
    out, pos = [], 0
    while data[pos:pos + 3] == b"\xff\xd8\xff" and (end := data.find(b"\xff\xd9", pos)) >= 0:
        out.append(data[pos:end + 2])
        pos = end + 2
    return out


class Frames(Module):
    name = "media.frames"
    title = "Pictures from a video"
    title_ko = "동영상 속 장면"
    description = ("Saves still pictures of a local video with their time: changes of scene first, else "
                   "evenly spread. Text, codes and places can then be looked for in each.")
    description_ko = ("동영상에서 장면이 바뀌는 곳을 우선으로 사진을 뽑아 시각과 함께 저장합니다. "
                      "뽑은 사진마다 글자, 코드, 위치를 찾을 수 있습니다.")
    category = "media"
    input_types = frozenset({"file"})
    output_types = frozenset({"image"})
    level = "passive"
    hosts = ()
    requires_bins = ("ffmpeg",)
    timeout = 600.0
    catalog_refs = ()

    _pixels = 0                 # of one picture of the video

    @staticmethod
    def _input(demuxer: str) -> list[str]:
        return ["-protocol_whitelist", "file,pipe", "-format_whitelist", demuxer,
                "-codec_whitelist", DECODERS, "-max_pixels", str(MAX_PIXELS), "-f", demuxer]

    async def _probe(self, ctx: Context, demuxer: str, data: bytes) -> dict[str, Any]:
        """Size, codec and duration, from a copy of the picture track that is only counted. Not ffprobe: that
        one refuses the file when the decoder of its sound is not on our list."""
        res = await ctx.run_bin(
            ["ffmpeg", "-nostdin", "-hide_banner", "-nostats", "-loglevel", "quiet", *self._input(demuxer),
             "-i", "input", "-map", "0:V:0", "-map_metadata", "-1", "-c", "copy", "-bitexact",
             "-f", "framecrc", "pipe:1"],
            timeout=60.0, network=False, workdir_files={"input": data})
        meta = track(res.stdout)
        if res.timed_out and not meta:
            raise ModuleError("reading the video took too long", code="timeout")
        if not meta or not res.timed_out and res.returncode != 0:
            raise ModuleError("no readable video track in this file; it is damaged, or it holds only sound",
                              code="bad_input")
        if not 0 < meta["width"] * meta["height"] <= MAX_PIXELS:
            raise ModuleError(f"the video is too large ({meta['width']}x{meta['height']})", code="bad_input")
        return meta

    async def _pass(self, ctx: Context, demuxer: str, data: bytes, keys: bool, chain: str, out: list[str],
                    timeout: float) -> BinResult:
        # a decoder keeps up to 16 pictures and some more for each thread; up to full HD that is little
        size = self._pixels * 3 // 2 * 20
        async with one_at_a_time(size if size > LARGE_VIDEO else 0):
            return await ctx.run_bin(
                ["ffmpeg", "-nostdin", "-hide_banner", "-nostats", "-loglevel", "quiet", "-threads", "4",
                 *(["-skip_frame", "nokey"] if keys else []), *self._input(demuxer), "-i", "input",
                 "-map", "0:V:0", "-an", "-sn", "-dn", "-map_metadata", "-1", "-vf", chain,
                 "-fps_mode", "passthrough", *out, "pipe:1"],
                timeout=timeout, network=False, workdir_files={"input": data})

    async def _samples(self, ctx: Context, demuxer: str, data: bytes, keys: bool, step: str, timeout: float
                       ) -> tuple[list[bytes], list[float], bool]:
        size = SIDE * SIDE
        res = await self._pass(ctx, demuxer, data, keys,
                               f"{step},scale={SIDE}:{SIDE}:flags=area,format=gray,{_TELL_TIME}",
                               ["-frames:v", str(MAX_SAMPLES), "-f", "rawvideo"], timeout)
        got = [res.stdout[i:i + size] for i in range(0, len(res.stdout) - size + 1, size)]
        at = times(res.stderr, len(got))
        return got[:len(at)], at, res.timed_out

    async def _decode(self, ctx: Context, demuxer: str, data: bytes, keys: bool, step: str, picks: list[int]
                      ) -> tuple[list[bytes], list[float]]:
        """The chosen frames as JPEG. What does not fit in one answer (50 MB) is asked for again."""
        pictures: list[bytes] = []
        at: list[float] = []
        while len(pictures) < len(picks):
            rest = picks[len(pictures):]
            which = "+".join(f"eq(n\\,{i})" for i in rest)
            res = await self._pass(
                ctx, demuxer, data, keys,
                f"{step},select='{which}',scale=w='min(iw,{EDGE})':h='min(ih,{EDGE})'"
                f":force_original_aspect_ratio=decrease,format=yuvj420p,{_TELL_TIME}",
                ["-frames:v", str(len(rest)), "-f", "image2pipe", "-c:v", "mjpeg", "-q:v", "2",
                 "-bitexact"], 180.0)
            got = split_jpegs(res.stdout)
            seen = times(res.stderr, len(got))
            if not seen:
                break
            pictures += got[:len(seen)]
            at += seen
        return pictures, at

    async def _small(self, ctx: Context, pictures: list[bytes], chain: str, out: list[str]) -> bytes:
        """Something made of the saved frames, which ffmpeg itself has written."""
        res = await ctx.run_bin(
            ["ffmpeg", "-nostdin", "-hide_banner", "-loglevel", "error", "-threads", "1",
             "-protocol_whitelist", "file,pipe", "-f", "mjpeg", "-c:v", "mjpeg", "-i", "frames.mjpg",
             "-vf", chain, "-fps_mode", "passthrough", *out, "pipe:1"],
            timeout=60.0, network=False, workdir_files={"frames.mjpg": b"".join(pictures)})
        return b"" if res.timed_out or res.returncode != 0 else res.stdout

    async def _hashes(self, ctx: Context, pictures: list[bytes]) -> list[str | None]:
        size = WIDTH * HEIGHT
        raw = await self._small(ctx, pictures, f"{DHASH_SCALE},format=gray", ["-f", "rawvideo"])
        if len(raw) != size * len(pictures):
            return [None] * len(pictures)
        return [dhash(raw[i:i + size]) for i in range(0, len(raw), size)]

    async def _overview(self, ctx: Context, pictures: list[bytes]) -> bytes:
        columns = min(len(pictures), 4 if len(pictures) <= 16 else 5 if len(pictures) <= 25 else 6)
        rows = -(-len(pictures) // columns)
        raw = await self._small(
            ctx, pictures, "scale=320:320:force_original_aspect_ratio=decrease,"
            f"tile={columns}x{rows}:margin=6:padding=6:color=white,format=yuvj420p",
            ["-frames:v", "1", "-f", "image2pipe", "-c:v", "mjpeg", "-q:v", "3", "-bitexact"])
        return raw if raw.startswith(b"\xff\xd8\xff") else b""

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        n = self.name
        max_bytes = opt_int(ctx, n, "max_bytes", DEFAULT_MAX, 1, 2 * 1024**3)
        want = opt_int(ctx, n, "frames", DEFAULT_FRAMES, 1, MAX_FRAMES)
        path, size = input_path(entity, 1 << 50)
        with open(path, "rb") as fh:
            demuxer = container(fh.read(400))
        if demuxer is None:                     # a document is no reason for an error
            yield say("video_unsupported")
            return
        if size > max_bytes:
            raise ModuleError(f"the video is too large ({size} bytes > {max_bytes})", code="bad_input")
        data = await asyncio.to_thread(read_all, path, max_bytes)
        meta = await self._probe(ctx, demuxer, data)
        self._pixels = meta["width"] * meta["height"]
        gap = max(MIN_STEP, (meta["duration"] or 0) / (MAX_SAMPLES - 1))
        # times without a value (NaN) are let through; the number of samples is limited all the same
        step = f"select='isnan(t)+isnan(prev_selected_t)+gte(t-prev_selected_t\\,{gap:.4f})'"
        keys = True
        samples, at, late = await self._samples(ctx, demuxer, data, True, step, 120.0)
        if len(samples) < want and not late:
            more, more_at, late = await self._samples(ctx, demuxer, data, False, step, 150.0)
            if len(more) > len(samples):
                samples, at, keys = more, more_at, False
        if not samples:
            raise ModuleError("no picture of this video can be decoded; it is damaged, or its format is not "
                              "on the list of formats we open", code="timeout" if late else "bad_input")
        if late:
            yield warn("the video takes too long to decode; its end may be missing", "partial")
        picks = choose(samples, at, want)
        pictures, at = await self._decode(ctx, demuxer, data, keys, step, picks)
        if not pictures:
            raise ModuleError("the chosen frames could not be decoded")
        if len(pictures) < len(picks):
            yield warn(f"only {len(pictures)} of {len(picks)} chosen frames could be decoded", "partial")
        looks = await self._hashes(ctx, pictures)
        overview = await self._overview(ctx, pictures)
        sheet = None
        if overview:
            sheet = await ctx.save_evidence(overview, content_type="image/jpeg", entity_ids=[entity.id],
                                            note=f"{n}: overview of {len(pictures)} frames")
            yield sheet
        codes = [time_code(t) for t in at]
        upd = mk(entity.type, entity.value, n, video={k: v for k, v in meta.items() if v},
                 frame_count=len(pictures), frame_times=codes,
                 frames_overview=sheet.sha256 if sheet else None)
        if upd:
            yield upd
        # a very long file name leaves no room for the time; the id of the video keeps it apart
        base = entity.value if len(entity.value) <= 150 else f"{entity.value[:120]}… {entity.id[-12:]}"
        known = known_pictures(ctx)
        for picture, seconds, code, look in zip(pictures, at, codes, looks, strict=True):
            frame = mk("image", f"{base} @ {code}", n, role="video_frame", time_code=code,
                       seconds=round(seconds, 3), video=entity.value, size=len(picture), dhash=look)
            if frame is None:
                continue
            ev = await ctx.save_evidence(picture, content_type="image/jpeg", entity_ids=[frame.id],
                                         note=f"{n}: frame at {code}")
            frame.attrs.update(evidence=ev.sha256, sha256=ev.sha256)
            yield ev
            yield frame
            yield rel(frame, entity, "derived_from", n, role="video_frame", time_code=code)
            if look:
                for f in alike(frame, look, known, n, skip=f"image:{base} @ "):
                    yield f
