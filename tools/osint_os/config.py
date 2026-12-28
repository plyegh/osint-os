"""Engine configuration (role ⑤).

Layers (later wins): package defaults ``osint_os/data/osint.toml`` → ``/etc/osint-os/osint.toml``
→ ``~/.config/osint-os/osint.toml``. Values whose type differs from the default are ignored
(with a warning), so a broken user file can never switch a safety setting to a weird type.
"""
from __future__ import annotations

import copy
import logging
import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from types import MappingProxyType
from typing import Any

from . import USER_AGENT

log = logging.getLogger(__name__)

SYSTEM_CONFIG = Path("/etc/osint-os/osint.toml")
MAX_CONFIG_BYTES = 1_000_000


def user_config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "osint-os"


def user_state_dir() -> Path:
    """What the programs remember by themselves; nothing in it is a setting."""
    base = os.environ.get("XDG_STATE_HOME", "")
    return (Path(base) if base.startswith("/") else Path.home() / ".local" / "state") / "osint-os"


def _read_toml(path: Path) -> dict[str, Any]:
    try:
        if not path.is_file():
            return {}
        if path.stat().st_size > MAX_CONFIG_BYTES:
            log.warning("ignoring oversized config %s", path)
            return {}
        with path.open("rb") as fh:
            return tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as e:
        log.warning("ignoring unreadable config %s: %s", path, e)
        return {}


def _defaults() -> dict[str, Any]:
    raw = resources.files("osint_os.data").joinpath("osint.toml").read_bytes()
    return tomllib.loads(raw.decode("utf-8"))


def _merge(base: dict[str, Any], over: Mapping[str, Any], where: str) -> None:
    for key, val in over.items():
        if key not in base:
            log.warning("%s: unknown config key %r ignored", where, key)
            continue
        cur = base[key]
        if isinstance(cur, dict):
            if isinstance(val, dict):
                _merge(cur, val, f"{where}.{key}")
            else:
                log.warning("%s: %r must be a table", where, key)
            continue
        ok = isinstance(val, type(cur)) or (isinstance(cur, float) and isinstance(val, int))
        if not ok or isinstance(val, bool) != isinstance(cur, bool):
            log.warning("%s: %r has wrong type, keeping default", where, key)
            continue
        base[key] = float(val) if isinstance(cur, float) else val


def load_raw(paths: list[Path] | None = None) -> dict[str, Any]:
    data = _defaults()
    for p in paths if paths is not None else [SYSTEM_CONFIG, user_config_dir() / "osint.toml"]:
        _merge(data, _read_toml(p), str(p))
    return data


NET_MODES = ("direct", "tor", "tor-strict")


def read_net_mode(mode_file: str | Path) -> str:
    """Raw mode from ``/run/osint-os/net-mode``: "direct" | "tor" | "tor-strict".

    Not our OS (no such directory): "direct". On our OS the boot writes the file, so a missing or
    unreadable one means that a step failed: "tor-strict", which never sends anything directly."""
    p = Path(mode_file)
    if not p.parent.is_dir():
        return "direct"
    try:
        if p.is_file():
            mode = p.read_text(encoding="utf-8", errors="replace")[:32].strip().lower()
            if mode in NET_MODES:
                return mode
    except OSError:
        pass
    return "tor-strict"


def _env_proxy() -> str:
    for k in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        v = os.environ.get(k, "").strip()
        if v:
            return v
    return ""


def _proxy(n: Mapping[str, Any], mode: str) -> tuple[str, str]:
    """Pick the proxy and its kind (see ``Config.proxy_kind``). Only the Tor proxy disables the
    engine's DNS/peer SSRF checks; environment proxies are opt-in (``use_env_proxy``, default
    false) because HTTPS_PROXY in a shell profile must never silently weaken the guard."""
    explicit, tor = n["proxy"].strip(), n["tor_proxy"].strip()
    if mode == "tor":
        return (explicit or tor), "tor"
    if explicit:
        same = explicit.replace("socks5h://", "socks5://") == tor.replace("socks5h://", "socks5://")
        return explicit, ("tor" if same else "other")
    if n["use_env_proxy"]:
        env = _env_proxy()
        if env:
            return env, "other"
    return "", ""


@dataclass(frozen=True, slots=True)
class Config:
    user_agent: str
    concurrency: int
    rate_per_host: float
    connect_timeout: float
    timeout: float
    max_body_bytes: int
    max_redirects: int
    allowed_ports: tuple[int, ...]
    dns_timeout: float
    proxy: str                 # "" = direct connection
    net_mode: str              # "direct" | "tor"
    cases_dir: str
    max_findings_per_module: int
    sandbox_max_stdout: int
    sandbox_max_stderr: int
    sandbox_extra_ro_binds: tuple[str, ...]
    evidence_max_bytes: int
    raw: Mapping[str, Any] = field(default_factory=dict)
    # "" = direct; "tor" = the Tor SOCKS proxy (Tor resolves names; local DNS and peer checks
    # are skipped so nothing leaks); "other" = any other proxy (explicit or opt-in env proxy):
    # the engine keeps its static and DNS SSRF checks, only the peer check is impossible.
    proxy_kind: str = ""
    # True when the mode file says "tor-strict": the firewall lets only the Tor daemon egress,
    # so sandboxed tools that ignore proxies fail closed instead of leaking.
    tor_strict: bool = False

    @property
    def via_tor(self) -> bool:
        """Traffic is meant to go through Tor: nothing may ask a name server or connect beside it."""
        return "tor" in (self.net_mode, self.proxy_kind)

    def as_settings(self) -> Mapping[str, Any]:
        """Read-only view handed to modules (Context.settings). Contains no secrets."""
        d = copy.deepcopy(dict(self.raw))
        d["net"] = {"mode": self.net_mode, "proxied": bool(self.proxy), "strict": self.tor_strict}
        d["engine"]["user_agent"] = self.user_agent
        return MappingProxyType(d)


def load_config(paths: list[Path] | None = None) -> Config:
    raw = load_raw(paths)
    e, h, n, s = raw["engine"], raw["http"], raw["net"], raw["sandbox"]
    raw_mode = read_net_mode(n["mode_file"])
    mode = "tor" if raw_mode == "tor-strict" else raw_mode
    proxy, kind = _proxy(n, mode)
    return Config(
        user_agent=e["user_agent"].strip() or USER_AGENT,
        concurrency=max(1, min(int(e["concurrency"]), 64)),
        rate_per_host=max(0.01, float(h["rate_per_host"])),
        connect_timeout=max(1.0, float(h["connect_timeout"])),
        timeout=max(1.0, float(h["timeout"])),
        max_body_bytes=max(1024, int(h["max_body_bytes"])),
        max_redirects=max(0, min(int(h["max_redirects"]), 5)),
        allowed_ports=tuple(int(p) for p in h["allowed_ports"] if isinstance(p, int)),
        dns_timeout=max(1.0, float(raw["dns"]["timeout"])),
        proxy=proxy,
        net_mode=mode,
        cases_dir=e["cases_dir"].strip(),
        max_findings_per_module=max(1, int(e["max_findings_per_module"])),
        sandbox_max_stdout=max(1024, int(s["max_stdout_bytes"])),
        sandbox_max_stderr=max(1024, int(s["max_stderr_bytes"])),
        sandbox_extra_ro_binds=tuple(str(x) for x in s["extra_ro_binds"]),
        evidence_max_bytes=max(1024, int(raw["evidence"]["max_bytes"])),
        raw=raw,
        proxy_kind=kind,
        tor_strict=raw_mode == "tor-strict",
    )
