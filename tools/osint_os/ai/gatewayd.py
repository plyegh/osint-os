"""``osint-gatewayd``: the PolicyGateway behind a unix socket (systemd *user* service of the
investigator ``osint``). Started as ``python3 -I -m osint_os.ai.gatewayd``.

Socket: ``/run/osint-gw/<uid>/gateway.sock`` — never a network listener.

Access control (defence in depth):
1. File system (review M-1: the investigator's ``$XDG_RUNTIME_DIR`` is never touched, so session
   sockets such as PipeWire's stay unreachable for ``osint-ai``). A dedicated rendezvous
   directory is created at boot by tmpfiles.d::

       d /run/osint-gw      0755 root root     -
       d /run/osint-gw/1000 2710 1000 osint-gw -

   i.e. owned by the investigator, group ``osint-gw`` (only member ``osint-ai``), traverse-only
   for the group, setgid so the socket inherits group ``osint-gw``. The socket is ``0660``. The
   daemon verifies the layout (root-owned parent that only root can write, directory owned by
   us, not a symlink) and refuses anything else. Without ``/run/osint-gw/<uid>`` (developer
   machines) it falls back to ``$XDG_RUNTIME_DIR/osint-os/gateway.sock``, owner only. Stale
   ``group:osint-gw`` ACL entries left on ``$XDG_RUNTIME_DIR`` by v0.1 are removed at start-up.
2. ``SO_PEERCRED``: the peer uid must be our own uid or ``osint-ai``; anything else is dropped.
3. Protocol: newline-delimited JSON-RPC 2.0, methods ``ping``, ``tools/list``, ``tools/call``
   only. Approval resolution is NOT exposed (it needs uid ``osint`` via Studio / ``osint
   approvals`` and a GUI/TTY confirmation). The audit actor is derived from ``SO_PEERCRED``
   only (review M-5): uid ``osint-ai`` -> ``mcp:osint-ai``, the investigator's own uid ->
   ``mcp:local``. Client-supplied ``actor`` / ``client`` values are ignored. ``only_case`` (the case of the
   session, from ``ai/launch``) is believed, for it only takes rights away: it holds against a model that was
   tricked, not against a program that was taken over and connects without it.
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
from .tools import CASE_RE

log = logging.getLogger("osint-gatewayd")

AI_USER = "osint-ai"
GW_GROUP = "osint-gw"
GW_BASE = Path("/run/osint-gw")
_RDV_PARENT_UID = 0          # /run/osint-gw must be root-owned (tests override)
AI_ACTOR = "mcp:osint-ai"
LOCAL_ACTOR = "mcp:local"
MAX_LINE = 256 * 1024
MAX_CONNECTIONS = 16
MAX_CONNECTIONS_AI = 4    # per-uid cap for osint-ai, so it cannot starve the investigator (L-2)
IDLE_TIMEOUT = 120.0      # between requests (a call in flight is bounded by CALL_TIMEOUT)
CALL_TIMEOUT = 1800.0
CONN_RATE = 2.0           # requests / second / connection (token bucket)
CONN_BURST = 10.0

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


def revoke_group(path: Path, gid: int) -> bool:
    """Remove a ``group:<gid>`` entry from the access ACL of ``path`` (if any). Returns True if
    an entry was removed. Used to clean up the v0.1 ACL on ``$XDG_RUNTIME_DIR`` (M-1)."""
    try:
        entries = _acl_decode(os.getxattr(path, _ACL_XATTR, follow_symlinks=False))
    except (OSError, ValueError):
        return False
    kept = [e for e in entries if not (e[0] == _GROUP and e[2] == gid)]
    if len(kept) == len(entries):
        return False
    named = [e for e in kept if e[0] in (_USER, _GROUP)]
    if not named:
        # Minimal ACL again: drop the xattr and restore plain mode bits (group = GROUP_OBJ).
        g = next((p for t, p, _ in kept if t == _GROUP_OBJ), 0)
        os.removexattr(path, _ACL_XATTR, follow_symlinks=False)
        st = os.lstat(path)
        os.chmod(path, (st.st_mode & ~0o070 & 0o7777) | (g << 3))
        return True
    kept = [e for e in kept if e[0] != _MASK]
    mask = 0
    for tag, p, _ in kept:
        if tag in (_USER, _GROUP, _GROUP_OBJ):
            mask |= p
    kept.append((_MASK, mask, _UNDEFINED_ID))
    os.setxattr(path, _ACL_XATTR, _acl_encode(kept), follow_symlinks=False)
    return True


# --------------------------------------------------------------------------- socket path
def runtime_dir() -> Path:
    return Path(os.environ.get("XDG_RUNTIME_DIR", "").strip() or f"/run/user/{os.getuid()}")


def rendezvous_dir(uid: int | None = None) -> Path:
    return GW_BASE / str(os.getuid() if uid is None else uid)


def default_socket_path() -> Path:
    env = os.environ.get("OSINT_GATEWAY_SOCK", "").strip()
    if env:
        return Path(env)
    rdv = rendezvous_dir()
    if rdv.is_dir():
        return rdv / "gateway.sock"
    return runtime_dir() / "osint-os" / "gateway.sock"     # dev fallback: owner only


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


def _check_rendezvous(d: Path, gid: int | None) -> bool:
    """Validate a tmpfiles-created rendezvous dir. Returns True if osint-ai may connect."""
    parent = os.lstat(d.parent)
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != _RDV_PARENT_UID or parent.st_mode & 0o022:
        raise PermissionError(f"{d.parent} must be a root-owned directory not writable by others")
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise PermissionError(f"{d} is not a directory owned by us")
    shared = gid is not None and st.st_gid == gid
    # group: traverse only (no listing); others: nothing; setgid so the socket gets the group
    # Only when it differs: the unit's RestrictSUIDSGID=yes refuses every chmod to a setgid mode,
    # also a no-op one, and tmpfiles.d has already set 2710 (H-2).
    want = 0o2710 if shared else 0o700
    have = stat.S_IMODE(st.st_mode)
    if have != want:
        try:
            os.chmod(d, want)
        except PermissionError as e:
            raise PermissionError(f"{d} has mode {have:04o}, need {want:04o}; as root run: "
                                  "systemd-tmpfiles --create osint-gw.conf") from e
    if not shared:
        log.warning("%s is not group %s: only uid %d can connect", d, GW_GROUP, os.getuid())
    return shared


def cleanup_legacy_acls(gid: int | None) -> None:
    """Remove the v0.1 ``group:osint-gw`` ACL entries from the investigator's runtime dir."""
    if gid is None:
        return
    rt = runtime_dir()
    for p in (rt, rt / "osint-os"):
        with contextlib.suppress(OSError):
            if os.lstat(p).st_uid == os.getuid() and revoke_group(p, gid):
                log.info("removed stale %s ACL from %s", GW_GROUP, p)


def prepare_socket_dir(sock: Path, *, acl: bool = True) -> bool:
    """Prepare the socket's directory. Returns True if group ``osint-gw`` may connect."""
    d = sock.parent
    gid = _gw_gid() if acl else None
    if acl:
        cleanup_legacy_acls(gid)
    if d.is_symlink():
        raise PermissionError(f"refusing symlink {d}")
    if d.parent == GW_BASE:
        return _check_rendezvous(d, gid) and acl
    _own_dir(d, 0o700)
    return False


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
        self._ai_conns = 0
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        shared = prepare_socket_dir(self.path, acl=self.acl)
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
        gid = _gw_gid()
        if shared and gid is not None:
            if os.lstat(self.path).st_gid == gid:          # inherited from the setgid directory
                os.chmod(self.path, 0o660)  # nosec B103 - group osint-gw only, dir 2710
            else:                                           # no setgid: ACL on our own socket only
                try:
                    grant_group(self.path, gid, 0o6)
                except OSError as e:
                    log.error("cannot grant %s access to the socket: %s", GW_GROUP, e)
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
    def _actor(self, uid: int) -> str:
        """Audit actor from SO_PEERCRED only (M-5); never from request parameters."""
        if self.ai_uid is not None and uid == self.ai_uid:
            return AI_ACTOR
        return LOCAL_ACTOR

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        sock = writer.get_extra_info("socket")
        try:
            uid = peer_uid(sock)
        except OSError:
            uid = -1
        is_ai = self.ai_uid is not None and uid == self.ai_uid
        if uid not in self.uids or self._conns >= MAX_CONNECTIONS or \
                (is_ai and self._ai_conns >= MAX_CONNECTIONS_AI):
            log.warning("rejected connection from uid %s", uid)
            self.gateway.log.write(actor=f"uid:{uid}", tool="-", result="denied: peer credentials"
                                   if uid not in self.uids else "denied: too many connections")
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
            return
        self._conns += 1
        self._ai_conns += is_ai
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
            self._ai_conns -= is_ai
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
        only = params.get("only_case", "")      # only takes rights away
        if not isinstance(only, str) or only and not re.fullmatch(CASE_RE, only):
            return _resp(rid, error=(-32602, "bad only_case"))
        if method == "tools/list":
            return _resp(rid, {"tools": self.gateway.tool_schemas(only)})
        if method == "tools/call":
            name, args = params.get("name"), params.get("arguments", {})
            if not isinstance(name, str):
                return _resp(rid, error=(-32602, "name required"))
            actor = self._actor(uid)      # params "actor"/"client" are deliberately ignored
            try:
                res = await asyncio.wait_for(self.gateway.call(actor, name, args, only_case=only),
                                             self.call_timeout)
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
    ap.add_argument("--socket", help="socket path (default /run/osint-gw/<uid>/gateway.sock)")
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
