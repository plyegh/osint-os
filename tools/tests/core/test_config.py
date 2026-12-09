from __future__ import annotations

from pathlib import Path

from osint_os import USER_AGENT
from osint_os.config import load_config


def test_defaults() -> None:
    c = load_config([])
    assert c.user_agent == USER_AGENT and c.concurrency == 8 and c.max_redirects == 5
    assert c.rate_per_host == 1.0 and c.max_body_bytes == 10_000_000
    assert c.proxy == "" and c.net_mode == "direct"


def test_layering_and_type_safety(tmp_path: Path) -> None:
    sys_cfg = tmp_path / "sys.toml"
    user_cfg = tmp_path / "user.toml"
    sys_cfg.write_text('[engine]\nconcurrency = 4\nuser_agent = "custom/1"\n[http]\nmax_redirects = 50\n')
    user_cfg.write_text('[engine]\nconcurrency = "lots"\nbogus = 1\n[http]\nrate_per_host = 2\n'
                        '[net]\nproxy = "socks5://127.0.0.1:9050"\n')
    c = load_config([sys_cfg, user_cfg, tmp_path / "missing.toml"])
    assert c.concurrency == 4            # wrong type in user file ignored
    assert c.user_agent == "custom/1"
    assert c.max_redirects == 5          # clamped to the contract maximum
    assert c.rate_per_host == 2.0        # int accepted for float
    assert c.proxy == "socks5://127.0.0.1:9050"


def test_broken_toml_ignored(tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text("this is = = not toml")
    assert load_config([bad]).concurrency == 8


def test_tor_mode_file(tmp_path: Path, monkeypatch) -> None:
    mode = tmp_path / "net-mode"
    mode.write_text("tor\n")
    cfgf = tmp_path / "c.toml"
    cfgf.write_text(f'[net]\nmode_file = "{mode}"\n')
    c = load_config([cfgf])
    assert c.net_mode == "tor" and c.proxy == "socks5://127.0.0.1:9050"
    assert c.as_settings()["net"] == {"mode": "tor", "proxied": True}
    mode.write_text("direct")
    monkeypatch.setenv("HTTPS_PROXY", "http://dev-proxy:3128")
    c = load_config([cfgf])
    assert c.net_mode == "direct" and c.proxy == "http://dev-proxy:3128"
