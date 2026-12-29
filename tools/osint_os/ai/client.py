"""Minimal async client for the osint-gatewayd unix socket (stdlib only; used by osint-mcp,
which runs as ``osint-ai`` and has no direct access to cases)."""
from __future__ import annotations

import asyncio
import base64
import binascii
import itertools
import json
import os
import stat
from pathlib import Path
from typing import Any

DEFAULT_SOCK = "/run/osint-gw/1000/gateway.sock"   # tmpfiles.d rendezvous dir (ai-gateway.md)
START_CMD = "systemctl --user restart osint-gatewayd"
NOT_RUNNING = ("the AI gateway is not running, so AI agents have no tools. "
               f"Start it as the investigator: {START_CMD}")
MAX_RESPONSE = 4 * 1024 * 1024
MAX_PICTURE = 700_000           # bytes, one in an answer
_ids = itertools.count(1)


def split_pictures(answer: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """(the answer with size and sha256 of its picture but without its bytes, the picture as the gateway gave
    it). More than one, another format or a larger one is left out."""
    given = answer.get("pictures")
    if not isinstance(given, list):
        return {k: v for k, v in answer.items() if k != "pictures"}, []
    good = []
    for p in given[:1]:
        try:
            data = p["data"]
            if p["mime"] in ("image/jpeg", "image/png") and len(data) <= MAX_PICTURE * 4 // 3 + 4 \
                    and base64.b64decode(data, validate=True):
                good.append({k: p[k] for k in ("mime", "width", "height", "sha256", "data")})
        except (KeyError, TypeError, ValueError, binascii.Error):
            continue
    return {**answer, "pictures": [{k: v for k, v in p.items() if k != "data"} for p in good]}, good


def say(en: str, ko: str) -> str:
    """For sentences that a first start depends on: the one in the language of the system."""
    lang = os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or ""
    return ko if lang.startswith("ko") else en


class GatewayUnavailable(RuntimeError):
    pass


class GatewayError(RuntimeError):
    pass


def socket_path() -> Path:
    return Path(os.environ.get("OSINT_GATEWAY_SOCK", "").strip() or DEFAULT_SOCK)


def check_socket(path: Path) -> None:
    try:
        st = os.stat(path)
    except FileNotFoundError:
        raise GatewayUnavailable(NOT_RUNNING) from None
    except PermissionError:
        raise GatewayUnavailable(f"no permission to reach {path} (not in group osint-gw?)") from None
    if not stat.S_ISSOCK(st.st_mode):
        raise GatewayUnavailable(f"{path} is not a socket")


class GatewayClient:
    def __init__(self, path: Path | None = None, *, client: str = "unknown", timeout: float = 1800.0,
                 only_case: str = "") -> None:
        self.path = path or socket_path()
        self.client = client
        self.timeout = timeout
        #: the case that this session was started for (``ai/launch``): the gateway refuses the others
        self.bound = {"only_case": only_case} if only_case else {}

    async def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        check_socket(self.path)
        rid = next(_ids)
        msg = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(self.path), limit=MAX_RESPONSE), 10.0)
        except ConnectionRefusedError:            # socket file left behind by a dead gateway
            raise GatewayUnavailable(NOT_RUNNING) from None
        except (OSError, TimeoutError) as e:
            raise GatewayUnavailable(f"cannot connect to OSINT gateway at {self.path}: {e}") from None
        try:
            writer.write((json.dumps(msg, ensure_ascii=False) + "\n").encode())
            await writer.drain()
            line = await asyncio.wait_for(reader.readline(), self.timeout)
        except (OSError, ValueError, TimeoutError) as e:
            raise GatewayError(f"gateway request failed: {type(e).__name__}") from None
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
        if not line:
            raise GatewayError("gateway closed the connection (rejected?)")
        resp = json.loads(line)
        if "error" in resp:
            raise GatewayError(str(resp["error"].get("message", "error"))[:500])
        return resp.get("result")

    async def list_tools(self) -> list[dict[str, Any]]:
        res = await self.request("tools/list", self.bound)
        return list(res.get("tools", [])) if isinstance(res, dict) else []

    async def call_tool(self, name: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
        res = await self.request("tools/call", {"name": name, "arguments": arguments or {},
                                                "client": self.client, **self.bound})
        if not isinstance(res, dict):
            raise GatewayError("malformed gateway response")
        return res


def gateway_problem(path: Path | None = None) -> str | None:
    """None if the gateway answers, else what the user can do, ending in the command (setup, launch)."""
    try:
        asyncio.run(GatewayClient(path, timeout=5.0).request("ping"))
    except (GatewayUnavailable, GatewayError, ValueError) as e:
        why = "" if str(e) == NOT_RUNNING else f" ({e})"
        return say(f"the AI gateway is not running{why}. It connects the AI to your cases. "
                   f"Start it in a terminal: {START_CMD}",
                   f"AI와 케이스를 이어 주는 프로그램(게이트웨이)이 꺼져 있습니다{why}. "
                   f"터미널에서 이렇게 켜세요: {START_CMD}")
    return None
