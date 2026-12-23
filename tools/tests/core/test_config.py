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
    assert c.net_mode == "tor" and c.proxy == "socks5h://127.0.0.1:9050" and c.proxy_kind == "tor"
    assert c.as_settings()["net"] == {"mode": "tor", "proxied": True, "strict": False}
    assert c.tor_strict is False

    mode.write_text("direct")
    monkeypatch.setenv("HTTPS_PROXY", "http://dev-proxy:3128")
    c = load_config([cfgf])
    # M-7: an inherited HTTPS_PROXY is ignored unless use_env_proxy is opted in
    assert c.net_mode == "direct" and c.proxy == "" and c.proxy_kind == ""
    cfgf.write_text(f'[net]\nmode_file = "{mode}"\nuse_env_proxy = true\n')
    c = load_config([cfgf])
    assert c.proxy == "http://dev-proxy:3128" and c.proxy_kind == "other"


def test_tor_strict_mode_file(tmp_path: Path) -> None:
    mode = tmp_path / "net-mode"
    mode.write_text("tor-strict\n")
    cfgf = tmp_path / "c.toml"
    cfgf.write_text(f'[net]\nmode_file = "{mode}"\n')
    c = load_config([cfgf])
    # strict behaves as Tor for the engine (proxy, no local DNS) and is flagged for the sandbox
    assert c.net_mode == "tor" and c.proxy_kind == "tor" and c.tor_strict is True
    assert c.as_settings()["net"]["strict"] is True


def test_missing_mode_file_on_our_os_is_never_direct(tmp_path: Path) -> None:
    cfgf = tmp_path / "c.toml"
    for name, content, strict in (("run/net-mode", None, True), ("run/net-mode", "junk", True),
                                  ("elsewhere/net-mode", None, False)):
        (tmp_path / "run").mkdir(exist_ok=True)
        if content:
            (tmp_path / name).write_text(content)
        cfgf.write_text(f'[net]\nmode_file = "{tmp_path / name}"\n')
        assert load_config([cfgf]).tor_strict is strict


def test_explicit_proxy_kind(tmp_path: Path) -> None:
    mode = tmp_path / "net-mode"
    mode.write_text("direct")
    cfgf = tmp_path / "c.toml"
    cfgf.write_text(f'[net]\nmode_file = "{mode}"\nproxy = "socks5://127.0.0.1:9050"\n')
    assert load_config([cfgf]).proxy_kind == "tor"
    cfgf.write_text(f'[net]\nmode_file = "{mode}"\nproxy = "http://127.0.0.1:8080"\n')
    assert load_config([cfgf]).proxy_kind == "other"


def test_package_default_ignores_env_proxy() -> None:
    from osint_os.config import _defaults
    assert _defaults()["net"]["use_env_proxy"] is False
