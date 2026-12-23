#!/usr/bin/env python3
"""Smoke test + screenshots of OSINT Studio in a real browser (dev only, not shipped).

    tools/.venv/bin/python gui/scripts/screenshots.py --chrome /usr/bin/google-chrome \
        --python tools/.venv/bin/python --out docs/design/screenshots

Needs the ``playwright`` Python package (any venv; pass --pw-python if it differs). Starts the
real backend exactly like the shell does (token through an inherited pipe, one-time code,
HttpOnly cookie), seeds a demo case in a temp dir (no network), drives the main screens and
fails if the browser reports any CSP violation or page error.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess  # nosec B404 - fixed argv
import sys
import tempfile
import urllib.request
from pathlib import Path


def check(ok: object, what: str) -> None:
    if not ok:
        raise SystemExit(f"smoke check failed: {what}")


def seed(cases_dir: Path) -> None:
    os.environ["OSINT_CASES_DIR"] = str(cases_dir)
    from osint_os import api
    from osint_os.core.entities import Entity, Evidence, Relation

    case = api.create_case("acme-2026", description="Vendor due diligence (demo data)",
                           scope=["example.com", "203.0.113.0/24"])
    st = case.store
    raw = b'{"name_value":"mail.example.com"}'
    sha, size = case.files.put(raw)
    ents = [Entity("domain", "example.com", trust="analyst", sources=["input"]),
            Entity("domain", "mail.example.com", sources=["infra.crtsh"], attrs={"evidence": [sha]}),
            Entity("domain", "www.example.com", sources=["infra.crtsh"]),
            Entity("ip", "203.0.113.7", sources=["infra.dns"], attrs={"ptr": "mail.example.com"}),
            Entity("ip", "203.0.113.8", sources=["infra.dns"]),
            Entity("asn", "AS64500", sources=["infra.rdap"], attrs={"name": "EXAMPLE-NET"}),
            Entity("certificate", "9f2c41a0be77e1d4", sources=["infra.crtsh"]),
            Entity("email", "admin@example.com", sources=["infra.rdap"]),
            Entity("organization", "ACME Corp", sources=["infra.rdap"]),
            Entity("technology", "nginx 1.26", sources=["infra.httpfinger"]),
            Entity("url", "https://example.com/login", sources=["infra.wayback"]),
            Entity("domain", "\u0435xample.com", sources=["infra.crtsh"], attrs={"note": "look-alike"})]
    for e in ents:
        st.upsert_entity(e)
    rels = [("domain:mail.example.com", "domain:example.com", "subdomain_of"),
            ("domain:www.example.com", "domain:example.com", "subdomain_of"),
            ("domain:mail.example.com", "ip:203.0.113.7", "resolves_to"),
            ("domain:www.example.com", "ip:203.0.113.8", "resolves_to"),
            ("ip:203.0.113.7", "asn:AS64500", "belongs_to"),
            ("ip:203.0.113.8", "asn:AS64500", "belongs_to"),
            ("certificate:9f2c41a0be77e1d4", "domain:example.com", "issued_for"),
            ("domain:example.com", "email:admin@example.com", "registered_by"),
            ("domain:example.com", "organization:acme corp", "registered_by"),
            ("domain:example.com", "technology:nginx 1.26", "uses_technology"),
            ("url:https://example.com/login", "domain:example.com", "hosted_on")]
    ids = {e.id for e in ents}
    for s, d, k in rels:
        if s in ids and d in ids:
            st.upsert_relation(Relation(s, d, k, source="demo"))
    st.add_evidence(Evidence(sha256=sha, module="infra.crtsh", url="https://crt.sh/?q=example.com&output=json",
                             content_type="application/json", size=size,
                             entity_ids=["domain:mail.example.com"]))
    st.start_run("demo1", "gui", "example.com", "domain:example.com", "passive", ["infra.crtsh", "infra.dns"])
    st.finish_run("demo1", "ok", {"modules": 2, "errors": 0, "entities": 11})
    case.audit_event("gui", "run.start", {"run_id": "demo1"})
    case.create_approval(actor="ai:anthropic", tool="request_active",
                         args={"target": "203.0.113.7", "modules": ["infra.portscan"], "level_max": "active"},
                         reason="Check which services are exposed on the mail server.")
    case.close()
    api.create_case("phishing-kit-17", description="Lookalike domains", allow_external_llm=True).close()


def start_backend(py: str, env: dict[str, str]) -> tuple[subprocess.Popen[bytes], int, str]:
    token = secrets.token_hex(32)
    r, w = os.pipe()
    proc = subprocess.Popen([py, "-m", "osint_os.studio.server", "--port", "0", "--token-fd", str(r)],  # nosec
                            pass_fds=(r,), stdout=subprocess.PIPE, env=env)
    os.close(r)
    os.write(w, (token + "\n").encode())
    os.close(w)
    port = int(proc.stdout.readline().strip())  # type: ignore[union-attr]
    return proc, port, token


def bootstrap(port: int, token: str) -> str:
    req = urllib.request.Request(f"http://127.0.0.1:{port}/api/session/bootstrap", method="POST",
                                 headers={"Authorization": f"Bearer {token}"}, data=b"")
    with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310 - loopback only
        return json.loads(resp.read())["code"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--chrome", default="/usr/bin/google-chrome")
    ap.add_argument("--python", default=sys.executable, help="python with osint_os installed")
    ap.add_argument("--out", default="docs/design/screenshots")
    a = ap.parse_args()
    from playwright.sync_api import sync_playwright

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="studio-shot-"))
    env = {**os.environ, "HOME": str(tmp / "home"), "XDG_CONFIG_HOME": str(tmp / "home/.config"),
           "OSINT_CASES_DIR": str(tmp / "cases")}
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "DISPLAY"):
        env.pop(k, None)
    os.environ.update({k: v for k, v in env.items() if k in ("HOME", "XDG_CONFIG_HOME")})
    seed(tmp / "cases")
    proc, port, token = start_backend(a.python, env)
    problems: list[str] = []
    try:
        code = bootstrap(port, token)
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=a.chrome, args=["--no-proxy-server"])
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on("console", lambda m: problems.append(f"console {m.type}: {m.text}")
                    if m.type in ("error", "warning") else None)
            page.on("pageerror", lambda e: problems.append(f"pageerror: {e}"))
            page.goto(f"http://127.0.0.1:{port}/auth#{code}")
            page.wait_for_url(f"http://127.0.0.1:{port}/")
            check("#" not in page.url, '"#" not in page.url')
            page.wait_for_selector(".case-card")
            page.keyboard.press("Control+j")         # AI tab: shows the pending approval queue
            page.wait_for_timeout(300)
            page.screenshot(path=str(out / "01-cases.png"))
            page.click(".case-card >> text=acme-2026")
            page.wait_for_selector(".view-switch")
            page.click(".view-switch >> text=Graph")
            page.wait_for_selector(".graph-canvas canvas")
            page.wait_for_timeout(1500)
            page.click(".view-switch >> text=Table")
            page.click("text=mail.example.com")
            page.click(".view-switch >> text=Graph")
            page.wait_for_timeout(1200)
            page.screenshot(path=str(out / "02-graph-inspector.png"))
            page.fill(".omni-field input", "example.com")
            page.wait_for_selector(".suggestion-panel .module-row", timeout=5000)
            page.wait_for_timeout(500)
            page.screenshot(path=str(out / "03-omni-suggestions.png"))
            page.keyboard.press("Escape")
            page.click(".navrail .nav-item >> nth=1")
            page.keyboard.press("Control+Shift+A")
            page.wait_for_selector(".approval-card")
            page.wait_for_timeout(400)
            page.screenshot(path=str(out / "04-approval-card-arming.png"))
            page.check(".approval-card input[type=checkbox]")
            page.wait_for_timeout(1700)
            page.screenshot(path=str(out / "05-approval-card-armed.png"))
            page.keyboard.press("Alt+3")
            page.wait_for_selector(".data-table")
            page.click(".data-table .link-btn")
            page.screenshot(path=str(out / "06-evidence.png"))
            page.click(".ev-detail >> text=Open…")
            page.wait_for_selector(".dialog")
            page.screenshot(path=str(out / "06b-external-link-dialog.png"))
            page.keyboard.press("Escape")
            page.keyboard.press("Alt+4")
            page.click(".tabs >> text=Audit log")
            page.wait_for_selector(".banner")
            page.screenshot(path=str(out / "07-timeline-audit.png"))
            page.keyboard.press("Alt+6")
            page.wait_for_selector(".security .summary")
            page.screenshot(path=str(out / "08-settings-security.png"))
            # end-to-end run over SSE with an offline module (geo links: no network)
            page.keyboard.press("Alt+2")
            page.fill(".omni-field input", "37.566500,126.978000")
            page.wait_for_selector(".suggestion-panel .module-row", timeout=5000)
            page.uncheck("text=Nearby OSM features (Overpass)")   # keep the smoke test offline
            page.focus(".omni-field input")
            page.keyboard.press("Control+Enter")
            page.wait_for_selector(".toast", timeout=15000)
            page.wait_for_timeout(1500)
            page.screenshot(path=str(out / "10-run-finished.png"))
            check("Done" in page.inner_text(".toasts"), "run finished toast")
            page.keyboard.press("Alt+6")
            page.click("text=Appearance & language")
            page.select_option("#lang", "ko")
            page.keyboard.press("Alt+2")
            page.wait_for_timeout(1200)
            page.screenshot(path=str(out / "09-investigate-ko.png"))
            # security smoke: injected-looking data stays text, cookie invisible to JS
            check(page.evaluate("document.cookie") == "", 'page.evaluate("document.cookie") == ""')
            check(page.evaluate("document.querySelectorAll('script').length") == 1, "single bundled script")
            browser.close()
    finally:
        proc.terminate()
        proc.wait(5)
    bad = [x for x in problems if "Content Security Policy" in x or "pageerror" in x]
    for x in problems:
        print(x)
    print(f"screenshots in {out}; {len(bad)} CSP/page errors")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
