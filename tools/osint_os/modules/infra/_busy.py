"""Requests to sources that are often overloaded (crt.sh, the Wayback Machine).

"Too busy to answer" is never "nothing found": the status 429 and every 5xx end in an error that says so and
says when to come back. ``ctx.http`` has already tried 429 and 503 again, as long as ``Retry-After`` asked for
no more than ``net.MAX_RETRY_WAIT`` seconds; here we only name a longer wait.
"""

from __future__ import annotations

from ...core.module import Context, HttpResponse, ModuleError
from ._common import Fetched, _check_status


def _wait(resp: HttpResponse) -> str:
    from ...core.net import MAX_RETRY_WAIT, retry_after_seconds  # late: loads the HTTP client
    seconds = retry_after_seconds(resp.headers.get("retry-after"), attempt=1)
    if seconds <= MAX_RETRY_WAIT:
        return ""
    minutes = int(-(-seconds // 60))
    return f"; it asks to wait {minutes} min" if minutes <= 1440 else "; it asks to wait more than a day"


async def fetch(ctx: Context, url: str, *, what: str, params: dict[str, str], max_bytes: int,
                timeout: float, not_found_ok: bool = False) -> Fetched | None:
    """Like ``_common.fetch``, but None (404) only for a source that uses 404 for "I have no such thing"."""
    resp = await ctx.http.get(url, params=params, max_bytes=max_bytes, timeout=timeout)
    if resp.status == 429 or resp.status >= 500:
        raise ModuleError(f"{what}: the source is busy (HTTP {resp.status}), try again later{_wait(resp)}. "
                          "This does not mean that there is nothing", code="rate_limited")
    if resp.status == 404 and not_found_ok:
        return None
    _check_status(resp, what)
    if not resp.content:
        raise ModuleError(f"{what}: empty answer; the source may be busy, try again later")
    ev = await ctx.save_evidence(
        resp.content, url=resp.url, content_type=str(resp.headers.get("content-type", ""))[:100],
        note=f"{ctx.module}: {what}" + (" (truncated)" if resp.truncated else ""))
    return Fetched(resp=resp, evidence=ev)
