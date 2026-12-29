// What the Details panel says about an item: known attributes as labelled, formatted facts.
// Everything else stays in "all raw values". Values are UNTRUSTED and returned as plain strings.
import { LINK_KINDS } from './links.js';
import { fullTime } from './media.js';
import { formatSize } from './safe.js';

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const text = (v) => (v === null || v === undefined || typeof v === 'object' ? '' : String(v).trim());
const list = (v) => (Array.isArray(v) ? v.map(text).filter(Boolean).slice(0, 20).join(', ') : text(v));

/** "2023:06:01 12:00:00+09:00" (EXIF) or ISO -> "2023-06-01 12:00 (+09:00)". The clock as it was written; no zone, no word about one. */
export function fileDate(v) {
  const m = /^(\d{4})[:-](\d{2})[:-](\d{2})(?:[ T](\d{2}):(\d{2})(?::\d{2}(?:\.\d+)?)?\s*(Z|[+-]\d{2}:?\d{2})?)?/i.exec(text(v));
  if (!m || m[1] === '0000') return '';
  const zone = !m[6] ? '' : /^(z|[+-]00:?00)$/i.test(m[6]) ? ' (UTC)' : ` (${m[6].slice(0, 3)}:${m[6].slice(-2)})`;
  return `${m[1]}-${m[2]}-${m[3]}${m[4] ? ` ${m[4]}:${m[5]}${zone}` : ''}`;
}

const two = (n) => String(n).padStart(2, '0');
const clock = (seconds) => `${seconds >= 3600 ? `${Math.floor(seconds / 3600)}:` : ''}${two(Math.floor(seconds / 60) % 60)}:${two(Math.floor(seconds) % 60)}`;
const DIRS = ['n', 'ne', 'e', 'se', 's', 'sw', 'w', 'nw'];
const direction = (deg) => ({ dir: DIRS[Math.round(deg / 45) % 8], deg: Math.round(deg) % 360 });

/** Minutes from UTC at a place: the zone written with its time, else Korean time in Korea, else from the longitude (`guessed`). */
function zoneAt(ent) {
  const m = /([+-])(\d{2}):?(\d{2})$/.exec(/\d:\d/.test(text(ent.attrs?.time)) ? text(ent.attrs.time) : '');
  if (m) return { minutes: (m[1] === '-' ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3])), guessed: false };
  const [lat, lon] = String(ent.value).split(',').map(Number);
  if (lat >= 33 && lat <= 39 && lon >= 124.5 && lon <= 132) return { minutes: 540, guessed: false };
  return { minutes: Math.round(lon / 15) * 60, guessed: true };
}

/** media.sun for the screen: the hours of daylight in the time of the place, {date, zone, guessed, at, rows}, or null. */
export function sunTable(ent) {
  const s = ent.attrs?.sun;
  if (!isObj(s) || !Array.isArray(s.hours)) return null;
  const { minutes, guessed } = zoneAt(ent);
  const row = (x) => {
    const ms = Date.parse(isObj(x) ? text(x.utc) : '');
    if (Number.isNaN(ms) || typeof x.azimuth_deg !== 'number' || typeof x.elevation_deg !== 'number') return null;
    const shadow = typeof x.shadow_azimuth_deg === 'number' && typeof x.shadow_ratio === 'number';
    return { time: new Date(ms + minutes * 60_000).toISOString().slice(11, 16), sun: direction(x.azimuth_deg), height: Math.round(x.elevation_deg),
      up: x.elevation_deg > 0, shadow: shadow ? direction(x.shadow_azimuth_deg) : null, length: shadow ? x.shadow_ratio.toFixed(1) : '' };
  };
  const abs = Math.abs(minutes);
  return { date: text(s.date), zone: `${minutes < 0 ? '-' : '+'}${two(Math.floor(abs / 60))}:${two(abs % 60)}`, guessed, today: s.time_from === 'now',
    at: s.time_from === 'now' ? null : row(s.at), rows: s.hours.slice(0, 48).map(row).filter((x) => x?.up) };
}

const REASONS = ['missing', 'damaged', 'unsupported'];
const LISTED = ['person', 'entity', 'vessel', 'aircraft'];

/** "published 2026-12-01", or when it was downloaded if the list does not say. */
export const listDate = (l, t) => (text(l.published) ? t('list.published', { date: fileDate(l.published) || text(l.published) })
  : text(l.list_date) ? t(text(l.list) === 'Wikidata' ? 'list.changed' : 'list.downloaded', { date: (fileDate(l.list_date) || text(l.list_date)).slice(0, 10) }) : '');

function regionNames(codes, lang) {
  let dn = null;
  try { dn = new Intl.DisplayNames([lang], { type: 'region' }); } catch { /* codes only */ }
  return (Array.isArray(codes) ? codes : [codes]).map(text).filter(Boolean).map((c) => {
    try { return (/^[A-Z]{2}$/.test(c) && dn?.of(c)) || c; } catch { return c; }
  }).join(', ');
}

/** The nearest town of a place (`near`, core/places.py), one line for each, or ''. The list is part of the system, no request is made. */
function nearTowns(near, t, lang) {
  if (!isObj(near)) return '';
  if (near.none_within_km) return t('near.none', { km: text(near.none_within_km) });
  const one = (p) => {
    const ko = lang === 'ko';
    const name = (ko && text(p.name_ko)) || text(p.name);
    const region = text(p.region) === text(p.name) ? '' : (ko && text(p.region_ko)) || text(p.region);
    const where = [region, regionNames(p.country, lang)].filter(Boolean).join(', ');
    return DIRS.includes(p.direction) ? t('near.town', { name, where, km: Math.round(Number(p.km)), dir: t(`near.dir.${p.direction}`) }) : t('near.close', { name, where });
  };
  const towns = [near, ...(Array.isArray(near.also) ? near.also.filter(isObj).slice(0, 2) : [])].filter((p) => text(p.name)).map(one);
  return towns.length ? [...towns, near.country_unclear === true ? t('near.border') : '', t('near.note')].filter(Boolean).join('\n') : '';
}

/** [{key, value}] with a `fact.<key>` string; {label, value} for labels found in a document. */
export function facts(ent, t, lang) {
  const a = ent.attrs || {};
  const out = [];
  const add = (key, value) => { const v = text(value); if (v) out.push({ key, value: v }); };
  const yes = (v) => (v === true ? t('fact.yes') : v === false ? t('fact.no') : '');
  add('near', ent.type === 'geo' ? nearTowns(ent.near, t, lang) : '');
  if (ent.type === 'file' || ent.type === 'image') {
    const x = isObj(a.exif) ? a.exif : {};
    const dim = x.ImageWidth && x.ImageHeight ? `${text(x.ImageWidth)} × ${text(x.ImageHeight)}` : '';
    if (a.role === 'video_frame') { add('timeCode', fullTime(a.time_code)); add('fromVideo', a.video); }
    add('size', [dim, a.size ? formatSize(a.size) : ''].filter(Boolean).join(' · '));
    add('format', x.FileType);
    add('pages', a.pages);
    if (ent.type === 'image' && a.exif) {
      add('taken', fileDate(x.DateTimeOriginal ? `${text(x.DateTimeOriginal)}${text(x.OffsetTimeOriginal)}` : x.CreateDate) || t('fact.none'));
      add('place', a.has_gps === true ? t('fact.inLinks') : t('fact.none'));
    }
    add('camera', [x.Make, x.Model].map(text).filter((v, i, xs) => v && !(i === 0 && xs[1].startsWith(v))).join(' '));
    add('author', list(x.Artist || x.Creator || x.Author));
    add('software', x.CreatorTool || x.Software || x.Producer);
    add('modified', fileDate(x.ModifyDate));
    if (isObj(a.fields)) {
      for (const [k, v] of Object.entries(a.fields).slice(0, 30)) if (text(v)) out.push({ label: k, value: text(v) });
    }
    add('text', a.ocr_text);
    add('dates', list(a.dates));
    add('excerpt', a.ocr_text ? '' : a.text);
  }
  if (isObj(a.chat_export)) {                      // media.chat_export: the texts themselves stay in the file
    const c = a.chat_export;
    add('chatFormat', c.format === 'mbox' ? t('chat.mbox') : c.format);
    add('chatMessages', c.messages);
    add('chatPeople', c.people_total);
    add('chatPeriod', c.first && c.last ? `${fileDate(c.first)} – ${fileDate(c.last)}${c.zone === 'local' ? ` · ${t('chat.zone.local')}` : ''}` : '');
  }
  if (isObj(a.link_info)) {                        // media.link_info: read from the text of the address
    const l = a.link_info;
    const parts = (Array.isArray(l.parts) ? l.parts : []).filter(isObj);
    add('linkMade', (Array.isArray(l.times) ? l.times : []).filter(isObj).slice(0, 5).map((x) => [fileDate(x.time),
      LINK_KINDS.includes(x.kind) ? t(`link.kind.${x.kind}`) : text(x.kind), x.unconfirmed === true ? t('link.unconfirmed') : ''].filter(Boolean).join(' · ')).join('\n'));
    add('linkThrough', list(l.leads_through));
    add('linkSharer', list(parts.filter((x) => x.person === true).map((x) => x.name)));
    add('linkTracking', list(parts.filter((x) => x.person !== true).map((x) => x.name)));
  }
  if (isObj(a.phone)) {
    add('number', a.phone.e164);
    add('country', regionNames(a.phone.countries || [], lang));
    if (a.phone.e164) add('valid', yes(a.phone.valid));
  }
  const mail = isObj(a.email_domain) ? a.email_domain : isObj(a.mail) ? a.mail : null;
  if (mail) {
    add('acceptsMail', yes(mail.accepts_mail));
    add('mx', list(mail.mx));
  }
  const dns = isObj(a.dns) ? a.dns : mail;
  if (isObj(dns?.spf)) add('spf', yes(dns.spf.present));
  if (isObj(dns?.dmarc)) add('dmarc', yes(dns.dmarc.present));
  if (isObj(a.rdap)) {
    const ev = isObj(a.rdap.events) ? a.rdap.events : {};
    add('registrar', a.rdap.registrar);
    add('registered', fileDate(ev.registration));
    add('expires', fileDate(ev.expiration));
    add('status', list(a.rdap.status));
  }
  if (isObj(a.http)) { add('title', a.http.title); add('server', a.http.banners?.server); }
  if (isObj(a.media) || isObj(a.gallery)) {        // a video or post (media.ytdlp, media.gallerydl)
    const post = Array.isArray(a.gallery?.post_metadata) ? a.gallery.post_metadata[0] : null;
    const v = isObj(a.media) ? a.media : isObj(post) ? post : {};
    add('files', a.gallery?.files);
    add('title', v.title);
    add('channel', v.channel || v.uploader || list(v.authors));
    add('uploaded', fileDate(v.upload_date || v.date));
    add('length', Number(v.duration) > 0 ? clock(Number(v.duration)) : '');
    add('views', typeof v.view_count === 'number' ? v.view_count.toLocaleString(lang) : '');
    add('about', text(v.description).slice(0, 600));
  }
  add('time', ent.type === 'geo' ? fileDate(a.time) : '');          // of the photo or of the last report
  if (isObj(a.satellite_scenes)) {
    const v = a.satellite_scenes;
    add('scenes', t('fact.scenesFound', { n: text(v.found), days: text(v.days) }));
    add('sceneNewest', fileDate(v.newest));
  }
  if (String(a.kind).startsWith('satellite_')) {
    add('taken', fileDate(a.date));
    add('cloud', typeof a.cloud_cover_percent === 'number' ? `${Math.round(a.cloud_cover_percent)}%` : '');
  }
  add('attribution', a.attribution);
  if (isObj(a.crypto)) { add('chain', a.crypto.chain); add('valid', yes(a.crypto.valid)); }
  if (isObj(a.btc_explorer)) { add('balance', a.btc_explorer.balance_btc && `${a.btc_explorer.balance_btc} BTC`); add('transactions', a.btc_explorer.tx_count); }
  if (isObj(a.shodan)) { add('ports', list(a.shodan.ports)); add('operator', a.shodan.org); }
  if (isObj(a.internetdb)) { add('ports', list(a.internetdb.ports)); }
  if (isObj(a.sanctions_check)) {
    const c = a.sanctions_check;
    const checked = (Array.isArray(c.lists) ? c.lists : []).filter(isObj);
    const names = (ls) => list(ls.map((l) => `${text(l.list)} (${listDate(l, t)})`));
    const [some, none] = [checked.filter((l) => l.hits > 0), checked.filter((l) => l.hits === 0)];
    const n = Number(c.candidates) || 0;
    const left = Number(c.left_out) || 0;
    if (n > 0) add('sanctions', t('fact.sanctionsHits', { n, lists: names(some.length ? some : checked) }));
    if (left > 0) add('sanctionsLeftOut', none.length ? t('fact.leftOutIn', { n: left, lists: names(none) }) : t('fact.leftOut', { n: left }));
    else add('sanctionsNone', names(none));       // only a complete look may say so
    add('sanctionsNot', list((Array.isArray(c.not_checked) ? c.not_checked : []).map((x) => (isObj(x)
      ? `${text(x.list)}${REASONS.includes(x.reason) ? ` (${t(`fact.reason.${x.reason}`)})` : ''}` : x))));
  }
  if (isObj(a.match)) {                            // a candidate (contract D2)
    add('matchedName', a.match.matched_name);
    add('score', a.match.score === undefined ? '' : t('fact.scoreOf', { n: text(a.match.score) }));
    add('matchList', [text(a.match.list), listDate(a.match, t), a.match.ref && t('fact.ref', { ref: text(a.match.ref) })].filter(Boolean).join(' · '));
    add('listedAs', LISTED.includes(a.listed_as) ? t(`fact.listed.${a.listed_as}`) : a.listed_as);
    add('program', a.program);
    add('details', a.details);
  }
  if (isObj(a.ripestat)) { add('operator', a.ripestat.holder); }
  if (isObj(a.tor)) { add('tor', t(a.tor.exit === true ? 'fact.torExit' : 'fact.torRelay')); }
  const move = isObj(a.adsb) ? a.adsb : isObj(a.ais) ? a.ais : null;
  if (move) {
    add('name', move.name);
    add('callsign', move.callsign);
    add('model', move.type_name || move.type);
    add('destination', move.destination);
  }
  add('registration', ent.type === 'aircraft' ? a.registration : '');
  if (isObj(a.wikidata)) {
    const w = a.wikidata;
    add('name', w.label);
    add('about', w.description);
    for (const k of ['born', 'died', 'founded', 'citizenship', 'occupations', 'positions_held', 'country', 'headquarters']) add(k, list(w[k]));
  }
  if (isObj(a.pgp)) { add('keyCreated', fileDate(a.pgp.created)); add('keyNames', list(a.pgp.uids)); }
  if (Array.isArray(a.gleif_records) && isObj(a.gleif_records[0])) {
    const g = a.gleif_records[0];
    add('lei', g.lei); add('jurisdiction', g.jurisdiction); add('status', g.entity_status); add('address', g.legal_address);
  }
  add('name', a.display_name || (ent.type === 'asn' || ent.type === 'netblock' ? a.name : ''));
  add('site', a.site);
  add('username', a.username);
  add('company', a.company);
  add('location', ent.type === 'account' ? a.location : '');
  add('operator', a.org);
  add('country', a.phone ? '' : regionNames(a.country || [], lang));
  add('issuer', a.issuer);
  add('validFrom', ent.type === 'certificate' ? fileDate(a.not_before) : '');
  add('validTo', ent.type === 'certificate' ? fileDate(a.not_after) : '');
  add('title', a.title);
  add('archived', /^\d{8}/.test(text(a.archived_first)) ? text(a.archived_first).replace(/^(\d{4})(\d{2})(\d{2}).*/, '$1-$2-$3') : '');
  add('foundIn', a.found_in);
  add('namedBy', ent.type === 'url' ? a.named_by_account : '');
  const seen = new Set();
  return out.filter((f) => { const k = `${f.key || f.label}`; if (seen.has(k)) return false; seen.add(k); return true; });
}

const pretty = (k) => String(k).replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase());

/** Links the investigator may open by hand: every `*_links` attribute, then catalog tools. */
export function nextLinks(attrs) {
  const out = [];
  const add = (label, url, manual = false) => {
    if (typeof url === 'string' && /^https?:\/\//i.test(url) && !out.some((x) => x.url === url)) out.push({ label: String(label), url, manual });
  };
  // {name: url | {url} | {pack or group: ...}}: link packs nest up to two levels (link_packs.build).
  // "open_and_search" holds sites that take no search word in the address
  const walk = (v, depth, manual = false) => Object.entries(v).forEach(([name, x]) => {
    if (isObj(x) && !x.url) { if (depth < 2) walk(x, depth + 1, name === 'open_and_search'); }
    else add(pretty(name), isObj(x) ? x.url : x, manual);
  });
  for (const [k, v] of Object.entries(attrs || {})) {
    if (!k.endsWith('_links') || typeof v !== 'object' || v === null) continue;
    if (Array.isArray(v)) v.forEach((x) => x && add(x.name || x.title || x.label || x.url, x.url));
    else walk(v, 0);
  }
  const links = out.length;
  if (Array.isArray(attrs?.catalog_tools)) attrs.catalog_tools.forEach((x) => isObj(x) && add(x.name || x.url, x.url));
  return { links: out.slice(0, links).slice(0, 40), tools: out.slice(links, links + 20) };
}

const objects = (v, max) => (Array.isArray(v) ? v : []).filter(isObj).slice(0, max);
const web = (v) => (/^https?:\/\/\S+$/i.test(text(v)) ? text(v) : '');
/** What an account shows of itself: {fields, repos, languages, posts, readme}, plain strings; empty where there is nothing. */
export function profileOf(attrs) {
  const a = attrs || {};
  return {
    fields: objects(a.fields, 50).map((f) => ({ name: text(f.name), value: text(f.value), url: web(f.value), verified: text(f.verified_at) })).filter((f) => f.name || f.value),
    repos: objects(a.repos, 100).map((r) => ({ name: text(r.name) || '?', description: text(r.description), homepage: web(r.homepage), language: text(r.language),
      stars: Number(r.stars) || 0, pushed: text(r.pushed), fork: r.fork === true })),
    languages: Array.isArray(a.languages) ? list(a.languages) : '',
    posts: objects(a.posts, 100).map((p) => ({ date: text(p.date), text: text(p.text), url: web(p.url) })).filter((p) => p.text || p.url),
    readme: text(a.readme),
  };
}

export const fingerprints = (attrs) => ['sha256', 'sha1', 'md5'].filter((k) => typeof attrs?.[k] === 'string')
  .map((k) => [k.toUpperCase().replace('SHA', 'SHA-'), attrs[k]]);
