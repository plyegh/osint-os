"""Review H-2: in Tor mode sandboxed tools must not bypass Tor (env SOCKS proxies are ignored by
aiohttp; requests resolves locally with socks5://)."""
from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest

from osint_os.core.context import RunContext
from osint_os.core.module import BinResult, EgressDenied, Module
from osint_os.core.runtime import Runtime
from osint_os.core.sandbox import SandboxLimits, _env, remote_dns_proxy, tor_argv

TOR = "socks5://127.0.0.1:9050"


def _mod(binary: str) -> type[Module]:
    class M(Module):
        name = f"test.{binary.lower()}"
        title = description = "x"
        category = "person"
        input_types = frozenset({"username"})
        requires_bins = (binary,)

        async def run(self, ctx, entity):  # pragma: no cover - not executed
            yield None
    return M


def _ctx(binary: str, limits: SandboxLimits, settings: dict[str, Any] | None = None) -> RunContext:
    return RunContext(case_id="c", module=_mod(binary), level_max="passive",
                      settings=settings or {"net": {"mode": "direct"}}, http=None, dns=None,  # type: ignore[arg-type]
                      store=None, files=None, scope=[], sink=lambda *a: None,  # type: ignore[arg-type]
                      sandbox_limits=limits)


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[tuple[list[str], SandboxLimits]]:
    seen: list[tuple[list[str], SandboxLimits]] = []

    async def fake(argv, *, limits, **kw):
        seen.append((list(argv), limits))
        return BinResult(0, b"", b"", False)
    monkeypatch.setattr("osint_os.core.context.run_sandboxed", fake)
    return seen


def test_env_proxy_is_socks5h() -> None:
    env = _env(SandboxLimits(proxy=TOR), network=True)
    assert env["ALL_PROXY"] == env["HTTPS_PROXY"] == "socks5h://127.0.0.1:9050"
    assert remote_dns_proxy("socks5h://h:1") == "socks5h://h:1"
    assert remote_dns_proxy("http://proxy:3128") == "http://proxy:3128"
    assert "ALL_PROXY" not in _env(SandboxLimits(proxy=TOR), network=False)


async def test_tor_refuses_tools_without_native_proxy(calls) -> None:
    ctx = _ctx("theHarvester", SandboxLimits(proxy=TOR, tor=True))
    with pytest.raises(EgressDenied, match="tor-strict"):
        await ctx.run_bin(["theHarvester", "-d", "example.com"], network=True)
    assert calls == []
    await ctx.run_bin(["theHarvester", "-h"], network=False)      # offline use stays possible
    assert calls[0][0] == ["theHarvester", "-h"]


async def test_tor_mode_from_settings_also_gates(calls) -> None:
    ctx = _ctx("theHarvester", SandboxLimits(proxy=TOR), {"net": {"mode": "tor", "proxied": True}})
    with pytest.raises(EgressDenied, match="use tor-strict"):
        await ctx.run_bin(["theHarvester", "-d", "example.com"])


@pytest.mark.parametrize(("binary", "url"), [("maigret", "socks5://127.0.0.1:9050"),
                                             ("sherlock", "socks5h://127.0.0.1:9050")])
async def test_tor_injects_native_proxy_flag(calls, binary: str, url: str) -> None:
    ctx = _ctx(binary, SandboxLimits(proxy=TOR, tor=True))
    await ctx.run_bin([binary, "--timeout", "5", "--", "alice"])
    assert calls[0][0] == [binary, "--proxy", url, "--timeout", "5", "--", "alice"]
    with pytest.raises(EgressDenied, match="set by the engine"):
        await ctx.run_bin([binary, "--proxy=http://evil:1", "--", "alice"])
    # a username that happens to be "--proxy" after "--" is data, not a flag
    await ctx.run_bin([binary, "--", "--proxy"])


async def test_tor_strict_allows_all(calls) -> None:
    ctx = _ctx("theHarvester", SandboxLimits(proxy=TOR, tor=True, tor_strict=True))
    await ctx.run_bin(["theHarvester", "-d", "example.com"])
    assert calls[0][0] == ["theHarvester", "-d", "example.com"]


def test_tor_argv_needs_socks_proxy() -> None:
    with pytest.raises(PermissionError):
        tor_argv(["maigret", "--", "a"], SandboxLimits(proxy="", tor=True))
    assert tor_argv(["x", "y"], SandboxLimits()) == ["x", "y"]     # direct mode: unchanged


def test_runtime_marks_tor_proxy_even_in_direct_mode(cfg, tmp_path: Path) -> None:
    """An explicit proxy equal to tor_proxy (proxy_kind "tor") must gate tools like Tor mode."""
    from osint_os.core.evidence import EvidenceFiles
    from osint_os.core.net import SharedNet
    from osint_os.core.store import Store
    c = dataclasses.replace(cfg, proxy=TOR, proxy_kind="tor", net_mode="direct")
    rt = Runtime(case_name="c", store=Store(tmp_path / "db"), files=EvidenceFiles(tmp_path / "ev", 10**6),
                 config=c, case_settings={}, registry={})
    import asyncio

    async def go() -> RunContext:
        shared = SharedNet(c)
        try:
            return rt._context(_mod("maigret"), None, "passive", shared, lambda *a: None)  # type: ignore[arg-type]
        finally:
            await shared.aclose()
    ctx = asyncio.run(go())
    assert ctx._limits.tor is True and ctx._limits.tor_strict is False
    rt.store.close()
