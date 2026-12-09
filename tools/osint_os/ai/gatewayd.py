"""``osint-gatewayd``: the PolicyGateway behind a unix socket (systemd *user* service of the
investigator ``osint``). Started as ``python3 -I -m osint_os.ai.gatewayd``.

Socket: ``$XDG_RUNTIME_DIR/osint-os/gateway.sock`` — never a network listener.

Access control (defence in depth):
1. File system. ``$XDG_RUNTIME_DIR`` (0700, owned by osint) gets one POSIX ACL entry
   ``group:osint-gw:--x`` (traverse only, no listing); ``osint-os/`` is 0700 + ``group:osint-gw:--x``;
   the socket is 0600 + ``group:osint-gw:rw-``. The image creates group ``osint-gw`` whose only
   member is ``osint-ai`` (hook 0940-osint-ai). ACLs are written with ``setxattr`` directly, so the
   ``acl`` package is not needed. If ``osint-gw`` does not exist, no ACL is added (owner only).
2. ``SO_PEERCRED``: the peer uid must be our own uid or ``osint-ai``; anything else is dropped.
3. Protocol: newline-delimited JSON-RPC 2.0, methods ``ping``, ``tools/list``, ``tools/call``
   only. Approval resolution is NOT exposed (it needs uid ``osint`` via Studio / ``osint
   approvals`` and a GUI/TTY confirmation). Requests from uid ``osint-ai`` always get the actor
   ``mcp:<client>``.
4. Limits: request line size, connections, per-connection request rate, idle and call timeouts,
   plus the PolicyGateway's per-actor rate limit.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import grp
import json
import logging
import os
import pwd
import re
import signal
import socket
import stat
import struct
import sys
import time
from pathlib import Path
from typing import Any

from .policy import PolicyGateway

log = logging.getLogger("osint-gatewayd")

AI_USER = "osint-ai"
GW_GROUP = "osint-gw"
MAX_LINE = 256 * 1024
MAX_CONNECTIONS = 16
IDLE_TIMEOUT = 600.0
CALL_TIMEOUT = 1800.0
CONN_RATE = 2.0           # requests / second / connection (token bucket)
CONN_BURST = 10.0
CLIENT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

# --------------------------------------------------------------------------- POSIX ACLs
_ACL_XATTR = "system.posix_acl_access"
_ACL_VERSION = 2
_USER_OBJ, _USER, _GROUP_OBJ, _GROUP, _MASK, _OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
_UNDEFINED_ID = 0xFFFFFFFF


def _acl_decode(raw: bytes) -> list[tuple[int, int, int]]:
    (ver,) = struct.unpack_from("<I", raw, 0)
    if ver != _ACL_VERSION or (len(raw) - 4) % 8:
        raise ValueError("unsupported ACL xattr")
    return [struct.unpack_from("<HHI", raw, off) for off in range(4, len(raw), 8)]


def _acl_encode(entries: list[tuple[int, int, int]]) -> bytes:
    entries = sorted(entries, key=lambda e: (e[0], e[2] if e[0] in (_USER, _GROUP) else 0))
    return struct.pack("<I", _ACL_VERSION) + b"".join(struct.pack("<HHI", *e) for e in entries)


def grant_group(path: Path, gid: int, perms: int) -> None:
    """Add/replace ``group:<gid>:<perms>`` in the access ACL of ``path`` (rwx bits 4/2/1).
    The mask is recomputed so the owning group's own (empty) permissions stay unchanged."""
    st = os.lstat(path)
    try:
        entries = _acl_decode(os.getxattr(path, _ACL_XATTR, follow_symlinks=False))
    except OSError:
        m = st.st_mode
        entries = [(_USER_OBJ, (m >> 6) & 7, _UNDEFINED_ID), (_GROUP_OBJ, (m >> 3) & 7, _UNDEFINED_ID),
                   (_OTHER, m & 7, _UNDEFINED_ID)]
    entries = [e for e in entries if not (e[0] == _GROUP and e[2] == gid) and e[0] != _MASK]
    entries.append((_GROUP, perms, gid))
    mask = 0
    for tag, p, _ in entries:
        if tag in (_USER, _GROUP, _GROUP_OBJ):
            mask |= p
    entries.append((_MASK, mask, _UNDEFINED_ID))
    os.setxattr(path, _ACL_XATTR, _acl_encode(entries), follow_symlinks=False)


# --------------------------------------------------------------------------- socket path
def default_socket_path() -> Path:
    env = os.environ.get("OSINT_GATEWAY_SOCK", "").strip()
    if env:
        return Path(env)
    rt = os.environ.get("XDG_RUNTIME_DIR", "").strip() or f"/run/user/{os.getuid()}"
    return Path(rt) / "osint-os" / "gateway.sock"


def _own_dir(path: Path, mode: int) -> None:
    if path.is_symlink():
        raise PermissionError(f"refusing symlink {path}")
    path.mkdir(mode=mode, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise PermissionError(f"{path} is not a directory owned by us")
    os.chmod(path, mode)


def _gw_gid() -> int | None:
    try:
        return grp.getgrnam(GW_GROUP).gr_gid
    except KeyError:
        return None


def allowed_uids() -> set[int]:
    uids = {os.getuid()}
    with contextlib.suppress(KeyError):
        uids.add(pwd.getpwnam(AI_USER).pw_uid)
    return uids


def ai_uid() -> int | None:
    try:
        return pwd.getpwnam(AI_USER).pw_uid
    except KeyError:
        return None


def prepare_socket_dir(sock: Path, *, acl: bool = True) -> None:
    d = sock.parent
    _own_dir(d, 0o700)
    gid = _gw_gid() if acl else None
    if gid is None:
        if acl:
            log.warning("group %s missing: only uid %d can connect", GW_GROUP, os.getuid())
        return
    try:
        rt = d.parent
        if os.lstat(rt).st_uid == os.getuid():
            grant_group(rt, gid, 0o1)        # traverse only
        grant_group(d, gid, 0o1)
    except OSError as e:
        log.error("cannot set ACLs for %s (%s): %s will not be able to connect", d, e, AI_USER)


def peer_uid(sock: socket.socket) -> int:
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", creds)
    return uid


# --------------------------------------------------------------------------- server
class _Bucket:
    def __init__(self, rate: float, burst: float) -> None:
        self.rate, self.burst, self.tokens, self.t = rate, burst, burst, time.monotonic()

    def take(self) -> bool:
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate)
        self.t = now
        if self.tokens < 1.0:
            return False
        self.tokens -= 1.0
        return True


def _resp(rid: Any, result: Any = None, error: tuple[int, str] | None = None) -> bytes:
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": rid}
    if error is not None:
        msg["error"] = {"code": error[0], "message": error[1]}
    else:
        msg["result"] = result
    return (json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


class GatewayServer:
    def __init__(self, gateway: PolicyGateway, sock_path: Path, *, uids: set[int] | None = None,
                 ai_uid_: int | None = None, call_timeout: float = CALL_TIMEOUT,
                 idle_timeout: float = IDLE_TIMEOUT, acl: bool = True) -> None:
        self.gateway = gateway
        self.path = sock_path
        self.uids = uids if uids is not None else allowed_uids()
        self.ai_uid = ai_uid_ if ai_uid_ is not None else ai_uid()
        self.call_timeout = call_timeout
        self.idle_timeout = idle_timeout
        self.acl = acl
        self._conns = 0
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        prepare_socket_dir(self.path, acl=self.acl)
        with contextlib.suppress(FileNotFoundError):
            if not stat.S_ISSOCK(os.lstat(self.path).st_mode):
                raise PermissionError(f"{self.path} exists and is not a socket")
            os.unlink(self.path)
        old = os.umask(0o177)
        try:
            self._server = await asyncio.start_unix_server(self._handle, path=str(self.path), limit=MAX_LINE)
        finally:
            os.umask(old)
        os.chmod(self.path, 0o600)
        gid = _gw_gid() if self.acl else None
        if gid is not None:
            try:
                grant_group(self.path, gid, 0o6)
            except OSError as e:
                log.error("cannot set socket ACL: %s", e)
        log.info("listening on %s (allowed uids %s)", self.path, sorted(self.uids))

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.path)

    async def serve_forever(self) -> None:
        if self._server is None:
            raise RuntimeError("server not started")
        async with self._server:
            await self._server.serve_forever()

    # ------------------------------------------------------------------ connection
    def _actor(self, uid: int, params: dict[str, Any]) -> str:
        client = str(params.get("client") or "unknown").lower()
        if not CLIENT_RE.fullmatch(client):
            client = "unknown"
        if uid == self.ai_uid and uid != os.getuid():
            return f"mcp:{client}"                    # osint-ai can never claim another actor kind
        want = str(params.get("actor") or f"mcp:{client}")
        return want if want.startswith(("mcp:", "ai:")) else f"mcp:{client}"

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        sock = writer.get_extra_info("socket")
        try:
            uid = peer_uid(sock)
        except OSError:
            uid = -1
        if uid not in self.uids or self._conns >= MAX_CONNECTIONS:
            log.warning("rejected connection from uid %s", uid)
            self.gateway.log.write(actor=f"uid:{uid}", tool="-", result="denied: peer credentials"
                                   if uid not in self.uids else "denied: too many connections")
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            return
        self._conns += 1
        bucket = _Bucket(CONN_RATE, CONN_BURST)
        try:
            while True:
                try:
                    line = await asyncio.wait_for(reader.readline(), self.idle_timeout)
                except (asyncio.LimitOverrunError, ValueError):
                    writer.write(_resp(None, error=(-32600, "request too large")))
                    break
                except TimeoutError:
                    break
                if not line:
                    break
                if not bucket.take():
                    writer.write(_resp(None, error=(-32000, "connection rate limit")))
                    await writer.drain()
                    continue
                writer.write(await self._dispatch(uid, line))
                await writer.drain()
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            self._conns -= 1
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def _dispatch(self, uid: int, line: bytes) -> bytes:
        try:
            req = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            return _resp(None, error=(-32700, "parse error"))
        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
            return _resp(None, error=(-32600, "invalid request"))
        rid = req.get("id")
        if not (rid is None or isinstance(rid, int | str)):
            rid = None
        params = req.get("params") or {}
        if not isinstance(params, dict):
            return _resp(rid, error=(-32602, "params must be an object"))
        method = req["method"]
        if method == "ping":
            return _resp(rid, {"pong": True})
        if method == "tools/list":
            return _resp(rid, {"tools": self.gateway.tool_schemas()})
        if method == "tools/call":
            name, args = params.get("name"), params.get("arguments", {})
            if not isinstance(name, str):
                return _resp(rid, error=(-32602, "name required"))
            actor = self._actor(uid, params)
            try:
                res = await asyncio.wait_for(self.gateway.call(actor, name, args), self.call_timeout)
            except TimeoutError:
                return _resp(rid, error=(-32001, "tool call timed out"))
            return _resp(rid, res)
        # Anything else — in particular approval resolution — does not exist on this socket.
        self.gateway.log.write(actor=f"uid:{uid}", tool=method[:64], result="denied: unknown method")
        return _resp(rid, error=(-32601, "method not found"))


async def _amain(sock: Path) -> int:
    server = GatewayServer(PolicyGateway(), sock)
    await server.start()
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    task = asyncio.create_task(server.serve_forever())
    await stop.wait()
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    await server.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="osint-gatewayd", description="OSINT OS AI policy gateway")
    ap.add_argument("--socket", help="socket path (default $XDG_RUNTIME_DIR/osint-os/gateway.sock)")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(name)s: %(levelname)s %(message)s", stream=sys.stderr)
    if os.geteuid() == 0:
        print("osint-gatewayd: refusing to run as root", file=sys.stderr)
        return 1
    os.umask(0o077)
    return asyncio.run(_amain(Path(a.socket) if a.socket else default_socket_path()))


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
