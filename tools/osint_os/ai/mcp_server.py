"""``osint-mcp``: stdio MCP server (official ``mcp`` SDK) spawned by Claude Code / Codex as user
``osint-ai``. It is a thin, stateless forwarder to osint-gatewayd's unix socket: it has no
case access of its own, never listens on a network socket, and fails closed when the gateway
is unreachable.

Env: ``OSINT_GATEWAY_SOCK`` (default /run/osint-gw/1000/gateway.sock),
``OSINT_MCP_CLIENT`` (``claude`` / ``codex``; only a label — the gateway derives the actor from
the peer uid and ignores it), ``OSINT_MCP_CASE`` (the case that ``ai/launch`` was given: the
gateway then refuses every other one. The program hands it on, the model cannot change it).

``osint-mcp --web-allowed CASE`` starts no server: exit status 0 when the gateway says that an AI may open
web pages in this case (``ai_web`` of ``case_list``, policy included), else 1, also after any error. It
prints nothing.
``ai/launch`` asks this before it lets a program use its own web search.
"""
from __future__ import annotations

import asyncio
import inspect
import json
import os
import re
import sys
from typing import Any

from .client import GatewayClient, GatewayError, GatewayUnavailable, check_socket, socket_path, split_pictures
from .guidance import GUIDE
from .questions import QUESTIONS, question_text
from .tools import CASE_RE

SERVER_NAME = "osint"
INSTRUCTIONS = GUIDE
WEB_SECONDS = 10.0


def _client_label() -> str:
    c = os.environ.get("OSINT_MCP_CLIENT", "unknown").strip().lower()
    return c if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", c) else "unknown"


def _only_case() -> str:
    """ValueError for something that is no name of a case: never start without the limit then."""
    case = os.environ.get("OSINT_MCP_CASE", "")
    if case and not re.fullmatch(CASE_RE, case):
        raise ValueError("OSINT_MCP_CASE is no name of a case")
    return case


class Forwarder:
    """Transport-independent handlers (tested directly)."""

    def __init__(self, client: GatewayClient) -> None:
        self.client = client

    async def list_tools(self) -> list[dict[str, Any]]:
        return await self.client.list_tools()

    async def call_tool(self, name: str, arguments: dict[str, Any] | None) -> tuple[
            str, bool, list[dict[str, Any]]]:
        """-> (text, is_error, pictures)."""
        try:
            res = await self.client.call_tool(name, arguments)
        except (GatewayUnavailable, GatewayError) as e:
            text = str(e).replace(str(self.client.path), "its socket")      # no local path for an AI
            return json.dumps({"ok": False, "error": text}), True, []
        res, pictures = split_pictures(res)
        return json.dumps(res, ensure_ascii=False), not bool(res.get("ok")), pictures


def build_server(fwd: Forwarder) -> Any:
    from mcp import types
    from mcp.server.lowlevel import Server

    def _tool(t: dict[str, Any]) -> Any:
        return types.Tool.model_validate({"name": t["name"], "description": t.get("description", ""),
                                          "inputSchema": t["input_schema"]})

    def _result(text: str, is_error: bool, pictures: list[dict[str, Any]]) -> Any:
        shown = [{"type": "image", "data": p["data"], "mimeType": p["mime"]} for p in pictures]
        return types.CallToolResult.model_validate(
            {"content": [{"type": "text", "text": text}, *shown], "isError": is_error})

    if "on_list_tools" in inspect.signature(Server.__init__).parameters:   # mcp >= 2
        async def on_list_tools(ctx: Any, params: Any) -> Any:
            return types.ListToolsResult(tools=[_tool(t) for t in await fwd.list_tools()])

        async def on_call_tool(ctx: Any, params: Any) -> Any:
            return _result(*await fwd.call_tool(params.name, dict(params.arguments or {})))

        async def on_list_prompts(ctx: Any, params: Any) -> Any:
            return types.ListPromptsResult(prompts=[types.Prompt(
                name=name, title=title, description=about,
                arguments=[types.PromptArgument(name=a, description=d, required=r) for a, d, r in wanted])
                for name, (title, about, wanted, _text) in QUESTIONS.items()])

        async def on_get_prompt(ctx: Any, params: Any) -> Any:
            try:
                text = question_text(params.name, dict(params.arguments or {}))
            except (KeyError, ValueError) as e:
                from mcp import MCPError
                raise MCPError(types.INVALID_PARAMS, f"bad prompt or argument: {e}") from None
            return types.GetPromptResult(messages=[types.PromptMessage(
                role="user", content=types.TextContent(type="text", text=text))])

        return Server(SERVER_NAME, instructions=INSTRUCTIONS, on_list_tools=on_list_tools,
                      on_call_tool=on_call_tool, on_list_prompts=on_list_prompts, on_get_prompt=on_get_prompt)

    server = Server(SERVER_NAME, instructions=INSTRUCTIONS)  # pragma: no cover - mcp 1.x API

    @server.list_tools()  # type: ignore[misc,untyped-decorator]  # pragma: no cover
    async def _lt() -> list[Any]:
        return [_tool(t) for t in await fwd.list_tools()]

    @server.call_tool()  # type: ignore[misc,untyped-decorator]  # pragma: no cover
    async def _ct(name: str, arguments: dict[str, Any]) -> Any:
        return _result(*await fwd.call_tool(name, arguments))

    return server


async def _run() -> None:
    from mcp.server.stdio import stdio_server
    server = build_server(Forwarder(GatewayClient(client=_client_label(), only_case=_only_case())))
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


async def web_allowed(client: GatewayClient, case: str) -> bool:
    res = await asyncio.wait_for(client.call_tool("case_list", {}), WEB_SECONDS)
    rows = res.get("data") if res.get("ok") is True else None
    return isinstance(rows, list) and any(
        isinstance(r, dict) and r.get("name") == case and r.get("ai_web") is True for r in rows)


def _web_status(case: str) -> int:
    try:
        return 0 if asyncio.run(web_allowed(GatewayClient(client=_client_label()), case)) else 1
    except Exception:  # noqa: BLE001 - no answer means no
        return 1


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args[:1] == ["--web-allowed"]:
        return _web_status(args[1]) if len(args) == 2 and os.geteuid() != 0 else 1
    if args:
        print("usage: osint-mcp [--web-allowed CASE]", file=sys.stderr)
        return 2
    import anyio
    path = socket_path()
    try:
        _only_case()
        check_socket(path)
    except (GatewayUnavailable, ValueError) as e:
        print(f"osint-mcp: {e}", file=sys.stderr)
        return 2
    if os.geteuid() == 0:
        print("osint-mcp: refusing to run as root", file=sys.stderr)
        return 1
    anyio.run(_run)
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
