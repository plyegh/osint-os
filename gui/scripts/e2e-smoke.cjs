#!/usr/bin/env node
// Offline headless e2e smoke test for OSINT Studio (dev/test only; not shipped, not in pytest).
//
//   node gui/scripts/e2e-smoke.cjs [--python tools/.venv/bin/python]
//
// Needs Node >= 22 and the `playwright` package resolvable by require() with its Chromium
// installed (not a dependency of gui/package.json on purpose). Starts the real backend like the
// shell does: a random 256-bit token written to an inherited pipe (never argv/env), 127.0.0.1,
// port 0. The backend wrapper (e2e_backend.py) seeds a fixture case in a temp dir and swaps the
// collection-key store for an in-memory fake, so no network, no real keyring, no user config.
// Checks: auth (401 without token, Host/Origin guards, one-time code exchange -> HttpOnly
// cookie, fragment stripped, replay refused), the main page loads under the CSP without errors,
// and Settings -> Source API keys renders, saves and removes a key without ever showing it.
'use strict';

const { spawn } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const repo = path.resolve(__dirname, '..', '..');
const argi = process.argv.indexOf('--python');
const python = argi > 0 ? process.argv[argi + 1] : path.join(repo, 'tools', '.venv', 'bin', 'python');
const SECRET = `e2e_${crypto.randomBytes(12).toString('hex')}`;

let failures = 0;
function check(ok, what) {
  if (ok) { console.log(`ok   ${what}`); return; }
  failures += 1;
  console.error(`FAIL ${what}`);
}

// Plain node:http (never a proxy) to 127.0.0.1.
function req(port, method, url, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
    const h = { Host: `127.0.0.1:${port}`, ...headers };
    if (data) { h['Content-Type'] = 'application/json'; h['Content-Length'] = data.length; }
    const r = http.request({ host: '127.0.0.1', port, method, path: url, headers: h, agent: false }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString() }));
    });
    r.setTimeout(10000, () => r.destroy(new Error('timeout')));
    r.on('error', reject);
    if (data) r.write(data);
    r.end();
  });
}

function startBackend(env) {
  const token = crypto.randomBytes(32).toString('hex');
  const child = spawn(python, ['-I', path.join(__dirname, 'e2e_backend.py'), '--port', '0', '--token-fd', '3'],
    { env, stdio: ['ignore', 'pipe', 'inherit', 'pipe'] });
  child.stdio[3].end(`${token}\n`);
  return new Promise((resolve, reject) => {
    let out = '';
    const timer = setTimeout(() => reject(new Error('backend did not print its port')), 30000);
    child.on('exit', (code) => reject(new Error(`backend exited early (${code})`)));
    child.stdout.on('data', (b) => {
      out += b.toString();
      const m = /^(\d+)\n/.exec(out);
      if (m) { clearTimeout(timer); resolve({ child, port: Number(m[1]), token }); }
    });
  });
}

async function main() {
  const { chromium } = require('playwright');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'osint-studio-e2e-'));
  for (const d of ['cases', 'config', 'home']) fs.mkdirSync(path.join(tmp, d), { mode: 0o700 });
  const env = {
    PATH: '/usr/bin:/bin', LANG: 'C.UTF-8',
    HOME: path.join(tmp, 'home'),
    OSINT_CASES_DIR: path.join(tmp, 'cases'),
    XDG_CONFIG_HOME: path.join(tmp, 'config'),
  };
  let backend;
  let browser;
  try {
    backend = await startBackend(env);
    const { port, token } = backend;
    const origin = `http://127.0.0.1:${port}`;
    const bearer = { Authorization: `Bearer ${token}` };
    check(port > 0, `backend listening on 127.0.0.1:${port}`);

    // ---- API auth guards
    check((await req(port, 'GET', '/api/health')).status === 401, 'no token -> 401');
    check((await req(port, 'GET', '/api/health', { headers: { Authorization: `Bearer ${'0'.repeat(64)}` } })).status === 401,
      'wrong token -> 401');
    check((await req(port, 'GET', '/api/health', { headers: bearer })).status === 200, 'bearer token -> 200');
    check((await req(port, 'GET', '/api/health', { headers: { ...bearer, Host: `localhost:${port}` } })).status === 421,
      'foreign Host header -> 421');
    check((await req(port, 'GET', '/api/sources/keys', { headers: { ...bearer, Origin: 'http://evil.example' } })).status === 403,
      'foreign Origin -> 403');
    const cases = JSON.parse((await req(port, 'GET', '/api/cases', { headers: bearer })).text);
    check(cases.some((c) => c.name === 'e2e-fixture'), 'fixture case visible');

    // ---- one-time code exchange (what the WebKit shell does)
    const code1 = JSON.parse((await req(port, 'POST', '/api/session/bootstrap', { headers: bearer })).text).code;
    check((await req(port, 'POST', '/auth/exchange', { body: { code: code1 } })).status === 403, 'exchange without Origin -> 403');
    const code = JSON.parse((await req(port, 'POST', '/api/session/bootstrap', { headers: bearer })).text).code;
    check(typeof code === 'string' && code.length >= 32, 'bootstrap issued a one-time code');

    browser = await chromium.launch();
    const context = await browser.newContext();
    const page = await context.newPage();
    const problems = [];
    page.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
    page.on('console', (m) => {
      if (m.type() === 'error' || /Content Security Policy/i.test(m.text())) problems.push(`console: ${m.text()}`);
    });
    page.on('request', (r) => { if (!r.url().startsWith(origin)) problems.push(`off-origin request: ${r.url()}`); });

    await page.goto(`${origin}/auth#${code}`);
    await page.waitForURL(`${origin}/`, { timeout: 15000 }).catch(() => {});
    check(page.url().startsWith(`${origin}/`) && !page.url().includes(code), 'exchange redirected to / and dropped the code');
    const cookies = await context.cookies(origin);
    const sess = cookies.find((c) => c.name === 'osint_studio_session');
    check(sess && sess.httpOnly && sess.sameSite === 'Strict', 'session cookie is HttpOnly + SameSite=Strict');
    check(!(await page.evaluate(() => document.cookie)).includes('osint_studio_session'), 'cookie invisible to page JS');
    const replay = await req(port, 'POST', '/auth/exchange', { headers: { Origin: origin }, body: { code } });
    check(replay.status === 401, 'code replay -> 401');
    const r = await req(port, 'GET', '/', { headers: bearer });
    check(/script-src 'self'/.test(r.headers['content-security-policy'] || ''), 'CSP header on the page');

    // ---- Settings -> Source API keys
    await page.goto(`${origin}/#/settings/sources`);
    await page.waitForSelector('li.source-key', { timeout: 15000 });
    const names = await page.$$eval('li.source-key', (els) => els.map((e) => e.getAttribute('data-source')));
    check(JSON.stringify(names) === JSON.stringify(['github', 'otx', 'urlscan']), `Sources tab lists keys (${names})`);
    const badge = (n) => page.textContent(`li[data-source="${n}"] .key-badge`);
    check((await badge('github')) === 'Not set', 'github badge = Not set');
    const field = page.locator('li[data-source="github"] input');
    check((await field.getAttribute('type')) === 'password', 'key field is type=password');
    await field.fill(SECRET);
    await page.click('li[data-source="github"] button[type=submit]');
    await page.waitForFunction(() => document.querySelector('li[data-source="github"] .key-badge')?.textContent === 'Key set',
      null, { timeout: 10000 });
    check(true, 'Save -> badge = Key set');
    check((await field.inputValue()) === '', 'field cleared after save');
    check(!(await page.content()).includes(SECRET), 'saved value not in the DOM');
    const list = await req(port, 'GET', '/api/sources/keys', { headers: bearer });
    check(!list.text.includes(SECRET) && JSON.parse(list.text).find((k) => k.name === 'github').set === true,
      'API reports set without the value');
    await page.click('li[data-source="github"] button.ghost');
    await page.waitForFunction(() => document.querySelector('li[data-source="github"] .key-badge')?.textContent === 'Not set',
      null, { timeout: 10000 });
    check(true, 'Remove -> badge = Not set');
    check(problems.length === 0, `no page errors / CSP violations / off-origin requests${problems.length ? `: ${problems.join(' | ')}` : ''}`);
  } finally {
    if (browser) await browser.close();
    if (backend) {
      backend.child.removeAllListeners('exit');
      backend.child.kill('SIGTERM');
    }
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  if (failures) {
    console.error(`${failures} check(s) failed`);
    process.exit(1);
  }
  console.log('e2e smoke: all checks passed');
}

main().catch((e) => { console.error(`e2e smoke error: ${e.message}`); process.exit(1); });
