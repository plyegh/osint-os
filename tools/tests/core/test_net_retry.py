"""Bounded 429/503 retry in ctx.http (fake transport, fake sleep: no real waiting)."""
from __future__ import annotations

import email.utils
import time

import httpx
import pytest

from osint_os.core import net
from osint_os.core.net import retry_after_seconds

from .test_net import fake_dns, make_client, ok_response  # noqa: F401 - fixture re-export

URL = "https://api.example.org/q"


def scripted(statuses, headers=None):
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        i = len(calls)
        calls.append(req)
        st = statuses[min(i, len(statuses) - 1)]
        return ok_response(req, body=f"r{i}".encode(), status=st, headers=(headers or {}).get(i))
    return handler, calls


def with_fake_sleep(http):
    slept = []

    async def sleep(s):
        slept.append(s)
    http._sleep = sleep
    return slept


async def test_429_then_ok_honours_retry_after(cfg) -> None:
    handler, calls = scripted([429, 200], {0: {"Retry-After": "3"}})
    shared, http = make_client(cfg, handler)
    slept = with_fake_sleep(http)
    r = await http.get(URL)
    assert r.status == 200 and r.content == b"r1" and len(calls) == 2 and slept == [3.0]
    await shared.aclose()


async def test_max_two_retries_then_returns_last_response(cfg) -> None:
    handler, calls = scripted([503])
    shared, http = make_client(cfg, handler)
    slept = with_fake_sleep(http)
    r = await http.get(URL)
    assert r.status == 503 and len(calls) == 3 and slept == [1.0, 2.0]   # default back-off
    await shared.aclose()


async def test_retry_after_too_long_is_not_waited(cfg) -> None:
    handler, calls = scripted([429, 200], {0: {"Retry-After": "31"}})
    shared, http = make_client(cfg, handler)
    slept = with_fake_sleep(http)
    r = await http.get(URL)
    assert r.status == 429 and len(calls) == 1 and not slept
    await shared.aclose()


async def test_retry_respects_module_deadline(cfg) -> None:
    handler, calls = scripted([429, 429, 200], {0: {"Retry-After": "10"}, 1: {"Retry-After": "10"}})
    shared, http = make_client(cfg, handler)
    slept = with_fake_sleep(http)
    http.deadline = time.monotonic() + 12          # 10 s wait + 5 s margin does not fit
    r = await http.get(URL)
    assert r.status == 429 and len(calls) == 1 and not slept
    http.deadline = time.monotonic() + 60
    r = await http.get(URL)
    assert r.status == 200 and slept == [10.0] and len(calls) == 3
    await shared.aclose()


@pytest.mark.parametrize("status", [200, 404, 500, 502])
async def test_other_statuses_not_retried(cfg, status) -> None:
    handler, calls = scripted([status, 200])
    shared, http = make_client(cfg, handler)
    slept = with_fake_sleep(http)
    r = await http.get(URL)
    assert r.status == status and len(calls) == 1 and not slept
    await shared.aclose()


async def test_post_retry_replays_body_and_rechecks_policy(cfg) -> None:
    handler, calls = scripted([429, 200], {0: {"Retry-After": "0"}})
    shared, http = make_client(cfg, handler)
    with_fake_sleep(http)
    r = await http.post(URL, data={"q": "x"})
    assert r.status == 200 and [c.content for c in calls] == [b"q=x", b"q=x"]
    assert all(c.headers["user-agent"] == calls[0].headers["user-agent"] for c in calls)
    await shared.aclose()


def test_retry_after_parsing() -> None:
    now = 1_700_000_000.0
    assert retry_after_seconds("7", attempt=1) == 7.0
    assert retry_after_seconds(None, attempt=1) == 1.0
    assert retry_after_seconds("", attempt=2) == 2.0
    assert retry_after_seconds("-5", attempt=1) == 1.0
    assert retry_after_seconds("soon", attempt=1) == 1.0
    assert retry_after_seconds("9" * 100, attempt=1) == 1.0
    date = email.utils.formatdate(now + 20, usegmt=True)
    assert retry_after_seconds(date, attempt=1, now=now) == pytest.approx(20.0)
    past = email.utils.formatdate(now - 20, usegmt=True)
    assert retry_after_seconds(past, attempt=1, now=now) == 0.0
    assert net.MAX_RETRIES == 2 and net.MAX_RETRY_WAIT == 30.0
