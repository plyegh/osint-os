"""Per-host token buckets (async)."""
from __future__ import annotations

import asyncio
import time
from collections.abc import Callable


class TokenBucket:
    """Bucket of capacity ``burst`` refilled at ``rate`` tokens/second."""

    def __init__(self, rate: float, burst: float = 1.0, clock: Callable[[], float] = time.monotonic) -> None:
        self.rate = max(rate, 1e-3)
        self.burst = max(burst, 1.0)
        self._tokens = self.burst
        self._clock = clock
        self._last = clock()
        self._lock = asyncio.Lock()

    def slow_down(self, rate: float) -> None:
        self.rate = min(self.rate, max(rate, 1e-3))

    def _refill(self) -> None:
        now = self._clock()
        self._tokens = min(self.burst, self._tokens + (now - self._last) * self.rate)
        self._last = now

    async def acquire(self) -> None:
        async with self._lock:
            while True:
                self._refill()
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                await asyncio.sleep((1.0 - self._tokens) / self.rate)


class HostRateLimiter:
    """One bucket per host, shared by every module in a run. The effective rate for a host is
    the slowest rate any caller asked for, capped by the configured ceiling."""

    def __init__(self, ceiling: float) -> None:
        self.ceiling = ceiling
        self._buckets: dict[str, TokenBucket] = {}

    def bucket(self, host: str, rate: float) -> TokenBucket:
        rate = min(rate, self.ceiling) if rate > 0 else self.ceiling
        b = self._buckets.get(host)
        if b is None:
            b = self._buckets[host] = TokenBucket(rate)
        else:
            b.slow_down(rate)
        return b

    async def acquire(self, host: str, rate: float) -> None:
        await self.bucket(host.lower(), rate).acquire()
