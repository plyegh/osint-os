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
import re
from collections.abc import AsyncIterator, Sequence
from statistics import median
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import BinResult, Context, Module, ModuleError
from ._common import mk, opt_int, rel, warn
from ._files import input_path, read_all
from ._notes import say
from ._picture import DHASH_SCALE, HEIGHT, WIDTH, alike, dhash, known_pictures

DEFAULT_MAX = 512 * 1024**2
DEFAULT_FRAMES, MAX_FRAMES = 12, 40
MAX_PIXELS = 40_000_000         # one frame; 8K video has 33 million
MAX_SAMPLES = 1500
MIN_STEP = 0.2                  # seconds between two samples
SIDE = 32                       # a sample is 32x32 grey
CUT = 0.08                      # mean difference (0 to 1) of two samples that can be a change of scene ...
CUT_RATIO = 2.5                 # ... if it is this many times the usual difference: not a moving camera
EDGE = 2560                     # longest edge of a saved frame
#: decoders of ffmpeg that may be opened, whatever the file asks for
DECODERS = ("h264,hevc,av1,libdav1d,vp8,vp9,mpeg4,mpeg1video,mpeg2video,mjpeg,h263,msmpeg4,wmv2,wmv3,vc1,"
            "prores")
_NOT_VIDEO = (b"M4A ", b"M4B ", b"heic", b"heix", b"heim", b"heis", b"mif1", b"msf1", b"avif", b"avis")
_SHOWINFO = re.compile(rb"^\[Parsed_showinfo_\d+ @ 0x[0-9a-f]+\] n: *(\d+) +pts: *\S+ +pts_time:"
                       rb"(-?[0-9.]{1,20}|nan)\b", re.MULTILINE)
# Lines of ffmpeg about its input. Names and titles from the file are indented further than these.
_STREAM = re.compile(rb"^  Stream #0:\d{1,3}[^\n]{0,40}?: Video: (\w{1,30})[^\n]{0,300}?, "
                     rb"(\d{1,6})x(\d{1,6})\b", re.MULTILINE)
_DURATION = re.compile(rb"^  Duration: (\d{1,4}):(\d\d):(\d\d\.\d{1,3})", re.MULTILINE)


def container(head: bytes) -> str | None:
    """Demuxer of ffmpeg for the first bytes of a video, or None. No playlists: they name other files."""
    if head[4:8] == b"ftyp":
        return None if head[8:12] in _NOT_VIDEO else "mov"
    if head[4:8] in (b"moov", b"mdat", b"wide", b"free", b"skip"):
        return "mov"
    if head[:4] == b"\x1aE\xdf\xa3":
        return "matroska"
    if head[:4] == b"RIFF" and head[8:12] == b"AVI ":
        return "avi"
    if head[:4] == b"\0\0\x01\xba":
        return "mpeg"
    if head[:16] == bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c"):
        return "asf"
    if len(head) >= 389 and 0x47 in (head[0], head[4]) and (        # packets of 188 bytes, or 192 (cameras)
            head[0] == head[188] == head[376] or head[4] == head[196] == head[388]):
        return "mpegts"
    return None


def time_code(seconds: float) -> str:
    ms = round(max(0.0, seconds) * 1000)
    return f"{ms // 3_600_000:02d}:{ms // 60_000 % 60:02d}:{ms // 1000 % 60:02d}.{ms % 1000:03d}"


def times(stderr: bytes, count: int) -> list[float]:
    """Seconds of the first ``count`` pictures from the lines of the filter ``showinfo``."""
    out: list[float] = []
    for i, t in _SHOWINFO.findall(stderr)[:count]:
        if int(i) != len(out) or t.count(b".") > 1:
            break
        out.append(float(t) if t != b"nan" else 0.0)
    return out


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

    @staticmethod
    def _input(demuxer: str) -> list[str]:
        return ["-protocol_whitelist", "file,pipe", "-format_whitelist", demuxer,
                "-codec_whitelist", DECODERS, "-max_pixels", str(MAX_PIXELS), "-f", demuxer]

    async def _probe(self, ctx: Context, demuxer: str, data: bytes) -> dict[str, Any]:
        """Size, codec and duration from what ffmpeg says about its input. Not ffprobe: that one refuses the
        file when the decoder of its sound is not on our list."""
        res = await ctx.run_bin(
            ["ffmpeg", "-nostdin", "-hide_banner", "-nostats", *self._input(demuxer), "-i", "input",
             "-map", "0:V:0", "-c", "copy", "-frames:v", "1", "-f", "null", "-"],
            timeout=40.0, network=False, workdir_files={"input": data})
        if res.timed_out:
            raise ModuleError("reading the video took too long", code="timeout")
        stream = _STREAM.search(res.stderr)
        if res.returncode != 0 or not stream:
            raise ModuleError("no readable video track in this file; it is damaged, or it holds only sound",
                              code="bad_input")
        w, h = int(stream[2]), int(stream[3])
        if w * h > MAX_PIXELS:
            raise ModuleError(f"the video is too large ({w}x{h})", code="bad_input")
        t = _DURATION.search(res.stderr)
        duration = int(t[1]) * 3600 + int(t[2]) * 60 + float(t[3]) if t else 0.0
        return {"width": w, "height": h, "codec": stream[1].decode("ascii"), "duration": duration or None}

    async def _pass(self, ctx: Context, demuxer: str, data: bytes, keys: bool, chain: str, out: list[str],
                    timeout: float) -> BinResult:
        return await ctx.run_bin(
            ["ffmpeg", "-nostdin", "-hide_banner", "-nostats", "-loglevel", "info", "-threads", "4",
             *(["-skip_frame", "nokey"] if keys else []), *self._input(demuxer), "-i", "input",
             "-map", "0:V:0", "-an", "-sn", "-dn", "-map_metadata", "-1", "-vf", chain,
             "-fps_mode", "passthrough", *out, "pipe:1"],
            timeout=timeout, network=False, workdir_files={"input": data})

    async def _samples(self, ctx: Context, demuxer: str, data: bytes, keys: bool, step: str, timeout: float
                       ) -> tuple[list[bytes], list[float], bool]:
        size = SIDE * SIDE
        res = await self._pass(ctx, demuxer, data, keys,
                               f"{step},scale={SIDE}:{SIDE}:flags=area,format=gray,showinfo=checksum=0",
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
                ":force_original_aspect_ratio=decrease,format=yuvj420p,showinfo=checksum=0",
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
