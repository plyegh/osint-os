// Does a text fit the type chosen for it? The rules of core/entities.py normalize(), so that a typing
// mistake gets a hint before anything starts. When in doubt it fits: the server decides again.
import { punycodeHost } from './safe.js';

const ZERO_WIDTH = /[\u200B\u200E\u200F\uFEFF\u202A-\u202E\u2066-\u2069]/g;
const imoOk = (d) => [...d.slice(0, 6)].reduce((n, c, i) => n + Number(c) * (7 - i), 0) % 10 === Number(d[6]);
const inside = (v, max) => Math.abs(Number(v)) <= max;

const FITS = {
  aircraft: (v) => /^(?:(?:icao|hex)\s*:?\s*)?[0-9a-f]{6}$/i.test(v),
  vessel: (v) => /^(?:mmsi\s*:?\s*)?[0-9]{9}$/i.test(v) || imoOk(/^(?:imo\s*:?\s*)?([0-9]{7})$/i.exec(v)?.[1] || '0000001'),
  geo: (v) => { const m = /^(-?\d{1,2}(?:\.\d+)?)\s*,\s*(-?\d{1,3}(?:\.\d+)?)$/.exec(v); return !!m && inside(m[1], 90) && inside(m[2], 180); },
  ip: () => false,                       // recognition knows every valid address
  netblock: (v) => /^[\d.]+(\/\d{1,2})?$/.test(v) || /^[0-9a-f:.]*:[0-9a-f:.]*(\/\d{1,3})?$/i.test(v),
  asn: (v) => /^(?:AS)?\d{1,10}$/i.test(v),
  email: (v) => /^[^@\s]+@[^@\s]+$/.test(v),
  phone: (v) => /^\+?\d{5,17}$/.test(v.replace(/[^\d+]/g, '')),
  hash: (v) => /^[0-9a-f]{8,128}$/i.test(v),
  username: (v) => /^@*[\p{L}\p{M}\p{N}_.-]{1,64}$/u.test(v),
  domain: (v) => /^[^\s/@]+\.[^\s/@]+$/.test(v) && punycodeHost(v) !== null,
  url: (v) => /^(https?:\/\/)?[^\s/]+\.\S+$/i.test(v) || /^https?:\/\/\S+$/i.test(v),
};

/** True when `text` cannot be a `type`; `cands` = what the engine recognised in it. */
export function misfit(type, text, cands = []) {
  const v = String(text).replace(ZERO_WIDTH, '').normalize('NFC').trim();
  return !!FITS[type] && !cands.some((c) => c.type === type) && !FITS[type](v);
}

/** The text as the engine wants it for this type: an IMO number may be typed as its 7 digits alone. */
export const asType = (type, text) => (type === 'vessel' && /^[0-9]{7}$/.test(text) ? `imo:${text}` : text);

/** The host of a pasted address, for a check that wants a domain; '' when there is none. */
export function hostOf(type, text) {
  const v = String(text).replace(ZERO_WIDTH, '').trim();
  if (type !== 'domain' || !(/^https?:\/\//i.test(v) || /^[^\s/@]+\.[^\s/@]+[/:?#]/.test(v))) return '';
  try {
    const host = new URL(/^https?:\/\//i.test(v) ? v : `https://${v}`).hostname;
    return /^[\d.]+$|[[:]/.test(host) || !host.includes('.') ? '' : host;        // an IP address is no domain
  } catch { return ''; }
}

/** The type a written prefix names ("imo:9074728"), also when the number behind it is wrong. */
export const prefixType = (text) => (/^\s*(imo|mmsi)\s*:?\s*\d+\s*$/i.test(text) ? 'vessel' : /^\s*icao\s*:\s*\S+\s*$/i.test(text) ? 'aircraft' : null);

/** The hint for a type, `bad.<type>`. */
export const hintKey = (type) => (FITS[type] ? `bad.${type}` : 'bad.other');
