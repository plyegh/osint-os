// Settings → Source API keys: badges, write-only key field, request shapes, untrusted text.
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SettingsPage, SourcesSection } from '../src/components/Settings.jsx';
import { STRINGS } from '../src/lib/i18n.js';

globalThis.IS_REACT_ACT_ENVIRONMENT = true;
const EVIL = '<img src=x onerror="window.__pwned=1">';
const SECRET = 'ghp_TOPSECRETvalue0123456789';
let host;
let root;
let calls;
let keys;

function json(status, body) {
  return new Response(body === undefined ? null : JSON.stringify(body),
    { status, headers: body === undefined ? {} : { 'content-type': 'application/json' } });
}

function installFetch(handler) {
  calls = [];
  globalThis.fetch = vi.fn(async (url, opts = {}) => {
    calls.push({ url, method: opts.method, headers: opts.headers, body: opts.body });
    return handler(url, opts);
  });
}

const flush = async () => { for (let i = 0; i < 5; i += 1) await act(async () => { await Promise.resolve(); }); };

function setInput(input, value) {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  setter.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

const row = (name) => host.querySelector(`li[data-source="${name}"]`);

beforeEach(() => {
  host = document.createElement('div');
  document.body.appendChild(host);
  root = createRoot(host);
  keys = [
    { name: 'github', description: 'GitHub API token', set: true },
    { name: 'urlscan', description: `urlscan.io ${EVIL}`, set: false },
    { name: 'otx', description: 'AlienVault OTX', set: null },
  ];
  installFetch((url, opts) => {
    const m = /^\/api\/sources\/keys\/([^/]+)$/.exec(url);
    if (url === '/api/sources/keys' && (opts.method || 'GET') === 'GET') return json(200, keys);
    if (m && opts.method === 'PUT') {
      keys = keys.map((k) => (k.name === decodeURIComponent(m[1]) ? { ...k, set: true } : k));
      return json(204);
    }
    if (m && opts.method === 'DELETE') {
      keys = keys.map((k) => (k.name === decodeURIComponent(m[1]) ? { ...k, set: false } : k));
      return json(204);
    }
    return json(404, { detail: 'not found' });
  });
});
afterEach(() => { act(() => root.unmount()); host.remove(); delete globalThis.fetch; });

describe('Sources settings tab', () => {
  it('is listed in the settings navigation and renders the section', async () => {
    act(() => root.render(<SettingsPage section="sources" setSection={() => {}} prefs={{ lang: 'en' }} />));
    await flush();
    const nav = [...host.querySelectorAll('.settings-nav button')].map((b) => b.textContent);
    expect(nav).toContain(STRINGS.en['set.sources']);
    expect(host.querySelector('#set-h').textContent).toBe(STRINGS.en['set.sources']);
    expect(host.querySelectorAll('li.source-key')).toHaveLength(3);
  });

  it('shows set / unset / unknown badges as words and descriptions as text', async () => {
    act(() => root.render(<SourcesSection />));
    await flush();
    expect(row('github').querySelector('.key-badge').textContent).toBe(STRINGS.en['src.set']);
    expect(row('urlscan').querySelector('.key-badge').textContent).toBe(STRINGS.en['src.unset']);
    expect(row('otx').querySelector('.key-badge').textContent).toBe(STRINGS.en['src.unknown']);
    expect(host.querySelector('img, script')).toBeNull();
    expect(row('urlscan').textContent).toContain('<img src=x');
    expect(window.__pwned).toBeUndefined();
    // Remove only where a key may exist
    expect(row('urlscan').querySelector('button.ghost')).toBeNull();
    expect(row('github').querySelector('button.ghost')).not.toBeNull();
    // the key field is a password field that the browser must not autofill or spell-check
    const input = row('github').querySelector('input');
    expect(input.type).toBe('password');
    expect(input.getAttribute('autocomplete')).toBe('off');
    expect(input.getAttribute('spellcheck')).toBe('false');
  });

  it('Save sends PUT {value} with the CSRF header, clears the field and refreshes', async () => {
    act(() => root.render(<SourcesSection />));
    await flush();
    const input = row('urlscan').querySelector('input');
    const save = row('urlscan').querySelector('button[type=submit]');
    expect(save.disabled).toBe(true);
    act(() => setInput(input, SECRET));
    expect(save.disabled).toBe(false);
    await act(async () => { save.click(); });
    await flush();
    const put = calls.find((c) => c.method === 'PUT');
    expect(put.url).toBe('/api/sources/keys/urlscan');
    expect(JSON.parse(put.body)).toEqual({ value: SECRET });
    expect(put.headers['X-OSINT-Studio']).toBe('1');
    expect(row('urlscan').querySelector('input').value).toBe('');
    expect(row('urlscan').querySelector('.key-badge').textContent).toBe(STRINGS.en['src.set']);
    expect(host.textContent).not.toContain(SECRET);
    expect(host.innerHTML).not.toContain(SECRET);
  });

  it('Remove sends DELETE and the badge flips to unset', async () => {
    act(() => root.render(<SourcesSection />));
    await flush();
    await act(async () => { row('github').querySelector('button.ghost').click(); });
    await flush();
    const del = calls.find((c) => c.method === 'DELETE');
    expect(del.url).toBe('/api/sources/keys/github');
    expect(del.headers['X-OSINT-Studio']).toBe('1');
    expect(row('github').querySelector('.key-badge').textContent).toBe(STRINGS.en['src.unset']);
  });

  it('names are URL-encoded and server errors are shown as text', async () => {
    keys = [{ name: 'a/b', description: 'odd', set: false }];
    installFetch((url, opts) => (opts.method === 'PUT'
      ? json(400, { detail: `key rejected ${EVIL}` }) : json(200, keys)));
    act(() => root.render(<SourcesSection />));
    await flush();
    act(() => setInput(host.querySelector('input'), 'x'));
    await act(async () => { host.querySelector('button[type=submit]').click(); });
    await flush();
    expect(calls.find((c) => c.method === 'PUT').url).toBe('/api/sources/keys/a%2Fb');
    expect(host.querySelector('.inline-error').textContent).toContain('key rejected <img');
    expect(host.querySelector('img')).toBeNull();
  });

  it('503 shows the unavailable message', async () => {
    installFetch(() => json(503, { detail: 'source key store not available' }));
    act(() => root.render(<SourcesSection />));
    await flush();
    expect(host.textContent).toContain(STRINGS.en['src.unavailable']);
  });

  it('Korean strings exist for every new key', () => {
    for (const k of Object.keys(STRINGS.en).filter((x) => x.startsWith('src.') || x === 'set.sources')) {
      expect(STRINGS.ko[k], k).toBeTruthy();
    }
  });
});
