from __future__ import annotations

import asyncio
import os
import stat
import time

from osint_os.core import ratelimit
from osint_os.core.net import SharedNet
from osint_os.core.ratelimit import HostRateLimiter, TokenBucket, wait_for_turn


async def test_bucket_rate() -> None:
    b = TokenBucket(rate=20.0)
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    for _ in range(5):
        await b.acquire()
    elapsed = loop.time() - t0
    assert 0.18 <= elapsed < 1.0          # first token immediate, then 4 x 50 ms


async def test_limiter_takes_slowest_rate_and_ceiling() -> None:
    lim = HostRateLimiter(ceiling=5.0)
    assert lim.bucket("a.com", 100.0).rate == 5.0       # ceiling
    assert lim.bucket("a.com", 2.0).rate == 2.0         # slower caller wins
    assert lim.bucket("a.com", 4.0).rate == 2.0         # never speeds up again
    assert lim.bucket("b.com", 1.0).rate == 1.0         # per host


async def test_hosts_independent() -> None:
    lim = HostRateLimiter(ceiling=1.0)
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    await asyncio.gather(*(lim.acquire(f"h{i}.com", 1.0) for i in range(5)))
    assert loop.time() - t0 < 0.5


async def test_two_runs_of_one_process_share_the_limit(cfg) -> None:
    a, b = SharedNet(cfg), SharedNet(cfg)
    t0 = time.monotonic()
    await a.limiter.acquire("slow.example.org", 5.0)
    await asyncio.gather(b.limiter.acquire("slow.example.org", 5.0),
                         a.limiter.acquire("SLOW.example.org", 5.0))
    assert time.monotonic() - t0 >= 0.38
    await a.aclose()
    await b.aclose()


def test_limit_works_in_another_event_loop() -> None:
    lim = HostRateLimiter(5.0)

    async def two() -> None:
        await asyncio.gather(*(lim.acquire("x.org", 5.0) for _ in range(2)))
    t0 = time.monotonic()
    asyncio.run(two())
    asyncio.run(two())
    assert time.monotonic() - t0 >= 0.58


def test_buckets_do_not_pile_up() -> None:
    lim = HostRateLimiter(1e6)
    for i in range(3000):
        lim.bucket(f"h{i}.org", 1e6)
    assert len(lim._buckets) <= 1100


async def test_turns_are_shared_between_processes(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    t0 = time.monotonic()
    await asyncio.gather(*(wait_for_turn("api.gdeltproject.org", 0.2) for _ in range(3)))   # 3 "processes"
    assert 0.38 <= time.monotonic() - t0 < 2
    f, = (tmp_path / "osint-os").iterdir()
    assert stat.S_IMODE(f.stat().st_mode) == 0o600
    for at in (1_800_000_000.0004, 1_800_000_000.0006, 1_800_000_000.9999999):    # never rounded up
        monkeypatch.setattr(ratelimit.time, "time", lambda at=at: at)
        f.write_text("junk")
        assert ratelimit._turn(f, 0.2) == 0 and 0 < ratelimit._turn(f, 0.2) <= 0.2
    monkeypatch.undo()
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    f.write_text("99999999999")                             # the clock was set back: do not wait for years
    await asyncio.wait_for(wait_for_turn("api.gdeltproject.org", 0.2), 1)
    f.write_text("junk")
    await asyncio.wait_for(wait_for_turn("api.gdeltproject.org", 0.2), 1)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "nope"))
    await asyncio.wait_for(wait_for_turn("api.gdeltproject.org", 5), 1)      # no such directory: no file
    assert not os.path.exists(tmp_path / "nope")
    assert "api.gdeltproject.org" in ratelimit.SHARED_HOSTS
