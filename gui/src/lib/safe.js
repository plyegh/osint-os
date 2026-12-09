// Helpers for showing UNTRUSTED collected data. Everything here returns plain strings that
// are rendered as React text nodes — never markup (ux.md §8.3).

// C0/C1 controls (except tab/newline), zero-width chars, line/paragraph separators,
// bidi embeddings/overrides/isolates, BOM.
const INVISIBLE = new RegExp(
  '[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F\\u007F-\\u009F\\u00AD\\u061C\\u180E' +
  '\\u200B-\\u200F\\u2028-\\u202E\\u2060-\\u2069\\uFEFF]', 'g');

/** Replace invisible / bidi / control characters by a visible escape like ⟨U+202E⟩. */
export function visible(value) {
  const s = value == null ? '' : String(value);
  return s.replace(INVISIBLE, (c) => `⟨U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}⟩`);
}

export function hasInvisible(value) {
  INVISIBLE.lastIndex = 0;
  const r = INVISIBLE.test(String(value ?? ''));
  INVISIBLE.lastIndex = 0;
  return r;
}

/** Middle ellipsis: "verylongsubdomain…example.com". */
export function middle(value, max = 28) {
  const s = visible(value);
  const chars = Array.from(s);
  if (chars.length <= max) return s;
  const keep = max - 1;
  const head = Math.ceil(keep / 2);
  const tail = Math.floor(keep / 2);
  return chars.slice(0, head).join('') + '…' + chars.slice(chars.length - tail).join('');
}

export function shortHash(sha) {
  const s = String(sha || '');
  return s.length > 16 ? `${s.slice(0, 12)}…${s.slice(-4)}` : s;
}

/** ASCII/punycode form of a host, or null when it cannot be parsed. */
export function punycodeHost(host) {
  try {
    return new URL(`http://${String(host).trim()}/`).hostname;
  } catch {
    return null;
  }
}

const SCRIPTS = [
  ['Latin', /\p{Script=Latin}/u],
  ['Cyrillic', /\p{Script=Cyrillic}/u],
  ['Greek', /\p{Script=Greek}/u],
  ['Armenian', /\p{Script=Armenian}/u],
  ['Hangul', /\p{Script=Hangul}/u],
  ['Han', /\p{Script=Han}/u],
  ['Arabic', /\p{Script=Arabic}/u],
  ['Hebrew', /\p{Script=Hebrew}/u],
];

/** Scripts used within one DNS label (digits/hyphens ignored). */
function labelScripts(label) {
  const found = new Set();
  for (const ch of label) {
    for (const [name, re] of SCRIPTS) if (re.test(ch)) found.add(name);
  }
  return found;
}

/** IDN analysis for a domain/host: {unicode, ascii, isIdn, mixedScript}. */
export function idnInfo(host) {
  const unicode = String(host || '');
  const ascii = punycodeHost(unicode) || unicode;
  const isIdn = /[^\x00-\x7F]/.test(unicode) || /(^|\.)xn--/i.test(ascii);
  const mixedScript = unicode.split('.').some((l) => labelScripts(l).size > 1);
  return { unicode, ascii, isIdn, mixedScript };
}

/** Parse a URL for the external-link dialog. Only http(s) is ever openable. */
export function externalUrl(raw) {
  let u;
  try {
    u = new URL(String(raw).trim());
  } catch {
    return { ok: false, reason: 'invalid' };
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return { ok: false, reason: 'scheme' };
  if (u.username || u.password) return { ok: false, reason: 'credentials' };
  return { ok: true, href: u.href, host: u.hostname, protocol: u.protocol, idn: idnInfo(u.hostname) };
}

const pad = (n) => String(n).padStart(2, '0');
/** ISO-8601-ish timestamp with explicit zone (ux.md §10). ts in seconds. */
export function formatTs(ts, utc = false) {
  if (!ts) return '—';
  const d = new Date(Number(ts) * 1000);
  if (Number.isNaN(d.getTime())) return '—';
  if (utc) {
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`;
  }
  const off = -d.getTimezoneOffset();
  const zone = off === 540 ? 'KST' : `UTC${off >= 0 ? '+' : '-'}${pad(Math.floor(Math.abs(off) / 60))}:${pad(Math.abs(off) % 60)}`;
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())} ${zone}`;
}

export function formatSize(n) {
  const v = Number(n) || 0;
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${(v / 1024 / 1024).toFixed(1)} MB`;
}

/** Compact JSON for display (mono). Never evaluated, never rendered as HTML. */
export function jsonText(value, max = 4000) {
  let s;
  try {
    s = JSON.stringify(value, null, 2);
  } catch {
    s = String(value);
  }
  s = visible(s ?? '');
  return s.length > max ? s.slice(0, max) + '\n…' : s;
}

/** Suggested case name for an input: "example-com-2026-12-09". */
export function suggestCaseName(input, now = new Date()) {
  const base = String(input || 'case')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48) || 'case';
  const date = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
  return `${/^[a-z0-9]/.test(base) ? base : 'c' + base}-${date}`.slice(0, 64);
}

export const CASE_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
