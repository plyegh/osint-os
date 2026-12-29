// Helpers for showing UNTRUSTED collected data. Everything here returns plain strings that
// are rendered as React text nodes — never markup (ux.md §8.3).

// C0/C1 controls (except tab/newline), zero-width chars, line/paragraph separators, bidi embeddings/overrides/isolates,
// BOM, interlinear annotations, Unicode tag characters (text that only a program reads), more variation selectors.
// The same as _RANGES in tools/osint_os/ai/untrusted.py, but for \r (a test compares them).
const INVISIBLE = new RegExp(
  '[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F\\u007F-\\u009F\\u00AD\\u061C\\u180E' +
  '\\u200B-\\u200F\\u2028-\\u202E\\u2060-\\u206F\\uFEFF\\uFFF9-\\uFFFB\\u{E0000}-\\u{E007F}\\u{E0100}-\\u{E01EF}]', 'gu');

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
  // URL turns the host into punycode; which letters it mixes shows only in the text as it was written
  const written = /^https?:\/\/([^/?#\\:]+)/i.exec(String(raw).trim())?.[1] || '';
  const idn = idnInfo(punycodeHost(written) === u.hostname ? written.toLowerCase() : u.hostname);
  return { ok: true, href: u.href, host: u.hostname, protocol: u.protocol, idn };
}

const two = (n) => String(n).padStart(2, '0');
const formats = new Map();
/** Never the clock settings of this computer or browser: they stay in UTC, so that a site cannot read them (contract U5). */
function formatIn(tz) {
  let f = formats.get(tz);
  if (!f) {
    const as = (timeZone) => new Intl.DateTimeFormat('en-US', { timeZone, hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric' });
    try { f = as(tz); } catch { f = as('UTC'); }
    formats.set(tz, f);
  }
  return f;
}
/** ISO-8601-ish timestamp that always names its zone (ux.md §10). ts in seconds; `tz`: name of a time zone. */
export function formatTs(ts, tz = 'UTC') {
  if (!ts) return '—';
  const d = new Date(Number(ts) * 1000);
  if (Number.isNaN(d.getTime())) return '—';
  const p = Object.fromEntries(formatIn(tz).formatToParts(d).map((x) => [x.type, Number(x.value)]));
  const off = Math.round((Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second) - Math.floor(d.getTime() / 1000) * 1000) / 60_000);
  const zone = tz === 'Asia/Seoul' && off === 540 ? 'KST'
    : !off && (tz === 'UTC' || formatIn(tz).resolvedOptions().timeZone === 'UTC') ? 'UTC'
      : `UTC${off >= 0 ? '+' : '-'}${two(Math.floor(Math.abs(off) / 60))}:${two(Math.abs(off) % 60)}`;
  return `${p.year}-${two(p.month)}-${two(p.day)} ${two(p.hour)}:${two(p.minute)}:${two(p.second)} ${zone}`;
}

export const formatDay = (ts, tz) => formatTs(ts, tz).slice(0, 10);
/** Time of day without date and zone, for lists that are grouped by day. */
export const formatTime = (ts, tz) => formatTs(ts, tz).slice(11, 19);

/** 12,345 */
export const count = (n, lang) => Number(n).toLocaleString(lang);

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

/** It was in the file of an imported case: "you" would be said of somebody else. */
export const cameAlong = (x, imported) => !!imported && !(x?.first_seen > imported.at);
export const MAX_TITLE = 120;
/** Case title proposed from what the investigator typed or added. */
export const suggestTitle = (input) => String(input || '').replace(/\s+/g, ' ').trim().slice(0, MAX_TITLE);
