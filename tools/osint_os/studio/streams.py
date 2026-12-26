"""Background runs (asyncio tasks) and Server-Sent-Event streams with heartbeat and bounded
queues. One RunState per run; any number of SSE subscribers may follow it and resume with
``Last-Event-ID`` (events are kept in a bounded ring buffer)."""
from __future__ import annotations

import asyncio
import contextlib
import json
import time
from collections import deque
from collections.abc import AsyncIterator, Callable
from typing import Any

HEARTBEAT = 15.0          # seconds between ": ping" comments
SUB_QUEUE = 1000          # per-subscriber bounded queue
RING = 5000               # events kept per run for replay
KEEP_FINISHED = 600.0     # seconds a finished run stays addressable
MAX_ACTIVE_RUNS = 4


def sse(data: Any, *, event: str | None = None, id_: int | None = None) -> bytes:
    out = []
    if id_ is not None:
        out.append(f"id: {id_}")
    if event:
        out.append(f"event: {event}")
    # json.dumps never emits raw newlines, so a single data line is always well-formed
    out.append("data: " + json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=str))
    return ("\n".join(out) + "\n\n").encode("utf-8")


class RunState:
    def __init__(self, case_name: str, run_id: str) -> None:
        self.case_name = case_name
        self.run_id = run_id
        self.seq = 0
        self.events: deque[tuple[int, dict[str, Any]]] = deque(maxlen=RING)
        self.subs: set[asyncio.Queue[tuple[int, dict[str, Any]] | None]] = set()
        self.done = False
        self.finished_at = 0.0
        self.task: asyncio.Task[None] | None = None
        self.status = "running"
        self.started = time.time()
        self.input = ""
        self._found: set[str] = set()       # ids seen in this run, its input included
        self.counts = {"modules_total": 0, "modules_done": 0, "entities": 0, "errors": 0}

    def publish(self, ev: dict[str, Any]) -> None:
        self.seq += 1
        item = (self.seq, ev)
        self.events.append(item)
        self._count(ev)
        for q in list(self.subs):
            try:
                q.put_nowait(item)
            except asyncio.QueueFull:
                # slow consumer: drop it; EventSource reconnects with Last-Event-ID and replays
                self.subs.discard(q)
                with contextlib.suppress(asyncio.QueueFull):
                    q.get_nowait()
                    q.put_nowait(None)

    def _count(self, ev: dict[str, Any]) -> None:
        k = ev.get("kind")
        if k == "started":
            self.counts["modules_total"] = len(ev.get("data", {}).get("modules", []))
            self.input = str(ev.get("data", {}).get("input", ""))[:4096]
            self._found.add(str((ev.get("data", {}).get("entity") or {}).get("id")))
        elif k in ("module_finished", "module_error"):
            self.counts["modules_done"] += 1
            if k == "module_error":
                self.counts["errors"] += 1
        elif k == "entity":
            self._found.add(str(ev.get("data", {}).get("id")))
            self.counts["entities"] = len(self._found) - 1
        elif k == "finished":
            self.status = str(ev.get("data", {}).get("status", "ok"))

    def close(self, status: str | None = None) -> None:
        if status:
            self.status = status
        self.done = True
        self.finished_at = time.monotonic()
        for q in list(self.subs):
            with contextlib.suppress(asyncio.QueueFull):
                q.put_nowait(None)

    def summary(self) -> dict[str, Any]:
        return {"run_id": self.run_id, "case": self.case_name, "status": self.status,
                "done": self.done, "started": self.started, "input": self.input, **self.counts}

    async def stream(self, last_id: int = 0) -> AsyncIterator[bytes]:
        q: asyncio.Queue[tuple[int, dict[str, Any]] | None] = asyncio.Queue(maxsize=SUB_QUEUE)
        self.subs.add(q)
        try:
            yield b"retry: 2000\n\n"
            sent = last_id
            for seq, ev in list(self.events):
                if seq > sent:
                    yield sse(ev, event="run", id_=seq)
                    sent = seq
            while not (self.done and q.empty()):
                try:
                    item = await asyncio.wait_for(q.get(), HEARTBEAT)
                except TimeoutError:
                    yield b": ping\n\n"
                    continue
                if item is None:
                    if not self.done:
                        return          # dropped as slow consumer: let the client reconnect
                    break
                seq, ev = item
                if seq > sent:
                    yield sse(ev, event="run", id_=seq)
                    sent = seq
            yield sse(self.summary(), event="end")
        finally:
            self.subs.discard(q)


class RunManager:
    def __init__(self) -> None:
        self.runs: dict[str, RunState] = {}

    def _gc(self) -> None:
        now = time.monotonic()
        for rid, st in list(self.runs.items()):
            if st.done and now - st.finished_at > KEEP_FINISHED:
                del self.runs[rid]

    def active(self) -> int:
        return sum(1 for s in self.runs.values() if not s.done)

    def get(self, case_name: str, run_id: str) -> RunState | None:
        self._gc()
        st = self.runs.get(run_id)
        return st if st is not None and st.case_name == case_name else None

    def list(self, case_name: str | None = None) -> list[dict[str, Any]]:
        self._gc()
        return [s.summary() for s in self.runs.values() if case_name in (None, s.case_name)]

    async def start(self, case_name: str, gen: AsyncIterator[Any], cleanup: Callable[[], None],
                    *, last: str = "finished") -> RunState:
        """Pull the first event synchronously (so gating errors surface as HTTP errors), then
        continue in a background task. ``last``: kind of the event that tells of a stop."""
        self._gc()
        if self.active() >= MAX_ACTIVE_RUNS:
            await _aclose(gen)
            cleanup()
            raise OverflowError(f"too many concurrent runs (max {MAX_ACTIVE_RUNS})")
        try:
            first = await gen.__anext__()
        except BaseException:
            await _aclose(gen)
            cleanup()
            raise
        st = RunState(case_name, first.run_id)
        st.publish(first.to_dict())
        self.runs[st.run_id] = st

        async def pump() -> None:
            status = None
            try:
                async for ev in gen:
                    st.publish(ev.to_dict())
            except asyncio.CancelledError:
                status = "cancelled"
                st.publish({"kind": last, "run_id": st.run_id, "module": "",
                            "data": {"status": "cancelled"}, "ts": time.time()})
                raise
            except Exception as e:  # noqa: BLE001 - surface to the UI, never crash the server
                status = "error"
                st.publish({"kind": "run_error", "run_id": st.run_id, "module": "",
                            "data": {"message": f"{type(e).__name__}: {str(e)[:500]}"}, "ts": time.time()})
            finally:
                await _aclose(gen)
                cleanup()
                st.close(status)

        st.task = asyncio.create_task(pump(), name=f"run-{st.run_id}")
        return st

    async def shutdown(self) -> None:
        tasks = [s.task for s in self.runs.values() if s.task and not s.task.done()]
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _aclose(gen: Any) -> None:
    aclose = getattr(gen, "aclose", None)
    if aclose is not None:
        with contextlib.suppress(Exception):
            await aclose()


async def sse_relay(source: AsyncIterator[dict[str, Any]], *, event: str = "message",
                    max_queue: int = 500) -> AsyncIterator[bytes]:
    """Relay an async iterator as SSE with heartbeats; cancels the producer when the client
    goes away. Bounded queue: a producer faster than the client is back-pressured."""
    q: asyncio.Queue[tuple[str, Any]] = asyncio.Queue(maxsize=max_queue)

    async def produce() -> None:
        try:
            async for item in source:
                await q.put(("item", item))
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            await q.put(("item", {"type": "error", "message": f"{type(e).__name__}: {str(e)[:300]}"}))
        finally:
            await q.put(("end", None))

    task = asyncio.create_task(produce())
    try:
        yield b"retry: 100000\n\n"
        while True:
            try:
                kind, item = await asyncio.wait_for(q.get(), HEARTBEAT)
            except TimeoutError:
                yield b": ping\n\n"
                continue
            if kind == "end":
                yield sse({"type": "end"}, event="end")
                return
            yield sse(item, event=event)
    finally:
        task.cancel()
        with contextlib.suppress(BaseException):
            await task
        await _aclose(source)
