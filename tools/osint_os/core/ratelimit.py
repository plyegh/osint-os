"""Per-host token buckets (async), shared by all runs of one process."""
from __future__ import annotations

import asyncio
import fcntl
import os
import stat
import threading
import time
from collections.abc import Callable
from pathlib import Path

from .fsutil import ensure_private_dir

MAX_BUCKETS = 1000
# Services that block an address which asks too often: the CLI, Studio and the AI gateway take turns.
SHARED_HOSTS = frozenset({"api.gdeltproject.org"})


class TokenBucket:
    """Bucket of capacity ``burst`` refilled at ``rate`` tokens/second. Usable from any event loop."""

    def __init__(self, rate: float, burst: float = 1.0, clock: Callable[[], float] = time.monotonic) -> None:
        self.rate = max(rate, 1e-3)
        self.burst = max(burst, 1.0)
        self._tokens = self.burst
        self._clock = clock
        self._last = clock()
        self._lock = threading.Lock()       # held for a moment only, never while waiting

    def slow_down(self, rate: float) -> None:
        self.rate = min(self.rate, max(rate, 1e-3))

    def _take(self) -> float:
        """0 when a token was taken, else the seconds until there is one."""
        with self._lock:
            now = self._clock()
            self._tokens = min(self.burst, self._tokens + (now - self._last) * self.rate)
            self._last = now
            if self._tokens >= 1.0:
                self._tokens -= 1.0
                return 0.0
            return max((1.0 - self._tokens) / self.rate, 1e-4)

    async def acquire(self) -> None:
        while wait := self._take():
            await asyncio.sleep(wait)

    def idle(self) -> bool:
        """True when it is full again, so a new bucket would do the same."""
        return self._tokens + (self._clock() - self._last) * self.rate >= self.burst


PROCESS_BUCKETS: dict[str, TokenBucket] = {}


class HostRateLimiter:
    """One bucket per host, shared by every module in a run and, with ``buckets``, by several runs. The
    effective rate for a host is the slowest rate any caller asked for, capped by the ceiling."""

    def __init__(self, ceiling: float, buckets: dict[str, TokenBucket] | None = None) -> None:
        self.ceiling = ceiling
        self._buckets = {} if buckets is None else buckets

    def bucket(self, host: str, rate: float) -> TokenBucket:
        rate = min(rate, self.ceiling) if rate > 0 else self.ceiling
        b = self._buckets.get(host)
        if b is None:
            if len(self._buckets) >= MAX_BUCKETS:
                for old in [h for h, x in self._buckets.items() if x.idle()]:
                    del self._buckets[old]
            b = self._buckets[host] = TokenBucket(rate)
        else:
            b.slow_down(rate)
        return b

    async def acquire(self, host: str, rate: float) -> None:
        host = host.lower()
        bucket = self.bucket(host, rate)
        await bucket.acquire()
        if host in SHARED_HOSTS:
            await wait_for_turn(host, 1 / bucket.rate)


async def wait_for_turn(host: str, interval: float) -> None:
    """Wait until no process of this user has asked ``host`` in the last ``interval`` seconds. The time of
    the last request is in a locked file of the runtime directory; without one only this process counts."""
    runtime = os.environ.get("XDG_RUNTIME_DIR", "")
    if not runtime or not os.path.isdir(runtime):
        return
    while True:
        try:
            wait = _turn(ensure_private_dir(Path(runtime) / "osint-os") / f"rate-{host}", interval)
        except OSError:
            return
        if not wait:
            return
        await asyncio.sleep(wait)


def _turn(path: Path, interval: float) -> float:
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)      # held for a read and a write
        except BlockingIOError:
            return 0.05                     # never block the event loop: time limits must work
        now = time.time()
        try:
            elapsed = now - float(os.read(fd, 40))
        except ValueError:
            elapsed = interval
        if 0 <= elapsed < interval:         # negative: the clock was set back
            return interval - elapsed
        os.ftruncate(fd, 0)         # not rounded: a time in the future looks like a clock set back
        os.pwrite(fd, repr(now).encode(), 0)
        return 0.0
    finally:
        os.close(fd)
