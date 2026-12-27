"""HTTP connections that ask nothing cannot keep Studio busy: uvicorn counts every open connection against
``limit_concurrency`` and answers 503 beyond it, but closes only those that already had an answer."""
from __future__ import annotations

import asyncio
import time

from uvicorn.protocols.http.h11_impl import H11Protocol

FIRST_REQUEST = 10.0       # seconds a new connection may stay silent
MAX_IDLE = 24              # beyond this the one that was silent for the longest time is closed


class QuietProtocol(H11Protocol):
    since = 0.0            # monotonic time of the last byte

    def connection_made(self, transport: asyncio.Transport) -> None:    # type: ignore[override]
        super().connection_made(transport)
        self.since = time.monotonic()
        self.timeout_keep_alive_task = self.loop.call_later(FIRST_REQUEST, self.timeout_keep_alive_handler)
        idle = [c for c in self.connections if isinstance(c, QuietProtocol) and c is not self and c.idle()]
        if len(idle) >= MAX_IDLE:
            min(idle, key=lambda c: c.since).transport.close()

    def data_received(self, data: bytes) -> None:
        self.since = time.monotonic()
        super().data_received(data)

    def idle(self) -> bool:
        """No request is being answered. Half a request counts as idle too."""
        return not self.transport.is_closing() and (self.cycle is None or self.cycle.response_complete)
