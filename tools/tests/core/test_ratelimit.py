from __future__ import annotations

import asyncio

from osint_os.core.ratelimit import HostRateLimiter, TokenBucket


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
