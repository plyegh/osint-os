// What media.codes, media.signature, media.frames and "looks alike" found, for the Details panel. Everything is UNTRUSTED text.
import { fileDate } from './attrs.js';
import { visible } from './safe.js';

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const text = (v, max = 200) => { const s = typeof v === 'string' || typeof v === 'number' ? visible(v).trim() : ''; return s.length > max ? `${s.slice(0, max)}…` : s; };

const KINDS = ['url', 'text', 'contact', 'email', 'phone', 'message', 'geo', 'wifi', 'product', 'crypto', 'binary', 'two_factor', 'private_key',
  'possible_key', 'recovery_phrase', 'password', 'login', 'token', 'esim', 'pairing', 'health', 'id_document'];

/** One of the kinds with words of ours in `codes.kind.<kind>`. */
export const codeKind = (kind, secret) => (KINDS.includes(kind) ? kind : secret ? 'other' : 'text');

/** The result came with an imported case and the check did not run on this computer. */
export const fromSender = (ent, part) => ent?.checked_here === false || ent?.attrs?.checked_here === false || part?.checked_here === false;

/** Codes of a picture: [{format, kind, text, secret, network, security, cut, hidden}]. The text is only ever shown, never a link.
 *  The engine writes `withheld` for a secret and keeps nothing but its kind. */
export function codesOf(attrs) {
  if (!Array.isArray(attrs?.codes)) return [];
  return attrs.codes.filter(isObj).slice(0, 50).map((c) => ({ format: text(c.format, 30) || '?', kind: codeKind(c.kind, c.withheld === true),
    secret: c.withheld === true, text: c.withheld === true ? '' : text(c.text, 4200), network: text(c.network, 100), security: text(c.security, 30),
    checked_here: c.checked_here !== false, cut: c.cut === true, hidden: c.hidden_characters === true }));
}

const LANGS = ['eng', 'kor', 'jpn', 'chi_sim', 'chi_tra', 'rus', 'ukr', 'ara'];
/** Names of the languages a picture was read in, or ''. */
export const ocrLangsOf = (attrs, t) => (Array.isArray(attrs?.ocr_langs_used) ? attrs.ocr_langs_used : []).slice(0, 5)
  .map((x) => (LANGS.includes(x) ? t(`ocr.lang.${x}`) : text(x, 20))).filter(Boolean).join(', ');

const RESULTS = ['valid', 'unknown_signer', 'altered', 'none'];
const REASONS = ['not_listed', 'no_list', 'revoked', 'expired', 'invalid'];

export const signerReason = (reason, t) => t(`sig.reason.${REASONS.includes(reason) ? reason : 'not_listed'}`);

/** The result of the signature check as {state, text, more[]}: one sentence that also says what it does not prove; null when not checked. */
export function signatureOf(attrs, t) {
  const c = attrs?.c2pa;
  if (!isObj(c) || !RESULTS.includes(c.result)) return null;
  const name = text(c.signer) || text(c.common_name) || '?';
  const tool = text(c.tool);
  const more = [];
  let say;
  if (c.result === 'valid') say = t(tool ? 'sig.valid.tool' : 'sig.valid', { name, tool });
  else if (c.result === 'unknown_signer') say = t('sig.unknown_signer', { name, reason: signerReason(c.reason, t) });
  else say = t(`sig.${c.result}`);
  if (c.result === 'altered' && name !== '?') more.push(t('sig.altered.name', { name }));
  if (text(c.remote)) more.push(t('sig.remote', { host: text(c.remote) }));
  if (c.uncovered === true) more.push(t('sig.uncovered'));
  if (Array.isArray(c.older_failures) && c.older_failures.some((x) => x !== 'signingCredential.untrusted')) more.push(t('sig.older'));
  if (text(c.time)) more.push(t(c.time_confirmed === true ? 'sig.time' : 'sig.timeSaid', { time: fileDate(c.time) || text(c.time, 40) }));
  if (c.result !== 'none' && text(c.list_date)) more.push(t('sig.list', { date: text(c.list_date, 40) }));
  return { state: c.result === 'valid' ? 'ok' : c.result === 'none' ? 'info' : 'attention', text: say, more };
}

const isFrame = (r, id) => r.kind === 'derived_from' && r.dst === id && r.attrs?.role === 'video_frame';
/** "00:01:02.500" -> "1:02" with `digits` of the fraction; hours only when there are some or `hours` asks for them. */
export function shortTime(code, digits = 0, hours = false) {
  const m = /^(\d{2,}):(\d\d):(\d\d)(?:\.(\d{1,3}))?$/.exec(String(code || ''));
  if (!m) return text(code, 20);
  const rest = digits ? `.${(m[4] || '').padEnd(3, '0').slice(0, digits)}` : '';
  return (Number(m[1]) || hours ? `${Number(m[1])}:${m[2]}:${m[3]}` : `${Number(m[2])}:${m[3]}`) + rest;
}
/** One time by itself: "0:04.1", without zeros that say nothing. */
export const fullTime = (code) => shortTime(code, /\.(\d*?)0*$/.exec(String(code || ''))?.[1].length || 0);

/** Pictures taken from this video, in the order of time: [{id, code, label}]. All times in one form: as short as keeps them apart. */
export function framesOf(ent) {
  const all = (ent?.relations || []).filter((r) => isFrame(r, ent.id)).map((r) => ({ id: r.src, code: text(r.attrs.time_code, 20) }))
    .sort((a, b) => (a.code < b.code ? -1 : a.code > b.code ? 1 : 0)).slice(0, 100);
  const hours = all.some((f) => /^0*[1-9]/.test(f.code.split(':')[0]));
  const labels = (digits) => all.map((f) => shortTime(f.code, digits, hours) || '?');
  const different = new Set(all.map((f) => f.code)).size;
  const best = [0, 1, 2].map(labels).find((xs) => new Set(xs).size === different) || labels(3);
  return all.map((f, i) => ({ ...f, label: best[i] }));
}
/** The connections that are listed by themselves: the frames of a video are its picture grid. */
export const listed = (ent) => (ent?.relations || []).filter((r) => !isFrame(r, ent.id));

/** How far apart two similar pictures are (0 to 64), or null. */
export const distanceOf = (r) => (r.attrs?.role === 'looks_alike' && Number.isInteger(r.attrs.distance) && r.attrs.distance >= 0 && r.attrs.distance <= 64 ? r.attrs.distance : null);
