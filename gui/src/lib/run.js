// State of one followed run, built from its events (docs/contracts/api.md, contract C1/C4).

import { LINK_KINDS } from './links.js';
import { visible } from './safe.js';

export const newRun = (caseName, runId, started = Date.now() / 1000) => ({
  run_id: runId, case: caseName, started, input: '', entity: null, active: [], modules_total: 0, modules_done: 0,
  errors: 0, codes: {}, found: [], checks: {}, done: false, status: 'running',
});

const newCheck = () => ({ state: 'waiting', n: 0, items: [], facts: false, notes: [], code: '', message: '', lists: null, outcome: '' });
const MAX_ITEMS = 20;
const MAX_NOTES = 5;
const notesOf = (v) => (Array.isArray(v) ? v : []).filter((x) => x && typeof x === 'object').slice(0, MAX_NOTES)
  .map((x) => ({ level: String(x.level || 'info'), message: String(x.message || ''), code: String(x.code || '') }));

/** What one event says about its check. */
function reduceCheck(run, ev) {
  if (!ev.module) return run;
  const d = ev.data || {};
  const c = run.checks[ev.module] || newCheck();
  const put = (patch) => ({ ...run, checks: { ...run.checks, [ev.module]: { ...c, ...patch } } });
  switch (ev.kind) {
    case 'module_finished': return put({ state: 'done', outcome: String(d.outcome || ''), notes: d.notes?.length ? notesOf(d.notes) : c.notes });
    case 'module_error': return put({ state: 'failed', code: errorCode(d.code), message: String(d.message || '') });
    case 'log':
      if (d.skipped && NOT_ASKED.includes(d.code)) return put({ state: 'done', outcome: 'not_checked', notes: notesOf([d]) });
      if (d.skipped) return put({ state: 'skipped', code: errorCode(d.code) });
      return d.level === 'debug' || c.notes.length >= MAX_NOTES ? run : put({ notes: [...c.notes, ...notesOf([d])] });
    case 'entity': {
      if (!d.id) return run;
      if (d.id === run.entity?.id) return put({ facts: true, ...(ev.module === LISTS_CHECK && d.attrs?.sanctions_check ? { lists: d.attrs.sanctions_check } : {}) });
      if (c.items.some((x) => x.id === d.id)) return run;
      const item = { id: d.id, type: String(d.type || ''), value: String(d.value || ''), candidate: !!d.attrs?.match, time: d.type === 'geo' ? d.attrs?.time : undefined };
      return put({ n: c.n + 1, items: c.items.length < MAX_ITEMS ? [...c.items, item] : c.items });
    }
    default: return run;
  }
}

/** Pure reducer: `run` + one RunEvent -> next `run`. */
export const reduceRun = (run, ev) => reduceTotals(reduceCheck(run, ev), ev);

function reduceTotals(run, ev) {
  const d = ev.data || {};
  switch (ev.kind) {
    case 'started':
      return { ...run, started: ev.ts || run.started, input: String(d.input || ''), entity: d.entity || null,
        modules_total: (d.modules || []).length, checks: Object.fromEntries((d.modules || []).map((m) => [m, newCheck()])) };
    case 'module_started':
      return { ...run, active: [...run.active, ev.module] };
    case 'module_finished':
    case 'module_error': {
      const x = { ...run, active: run.active.filter((m) => m !== ev.module), modules_done: run.modules_done + 1 };
      if (ev.kind === 'module_finished') return x;
      const code = errorCode(d.code);
      return { ...x, errors: run.errors + 1, codes: { ...run.codes, [code]: (run.codes[code] || 0) + 1 } };
    }
    case 'entity':      // what a run found: distinct items other than its own input
      return !d.id || d.id === run.entity?.id || run.found.includes(d.id) ? run : { ...run, found: [...run.found, d.id] };
    case 'finished':
      return { ...run, status: d.status || run.status, ...(Number.isInteger(d.changes) ? { watch: { changes: d.changes, first: rows(d.baseline).length, missed: new Set(rows(d.not_checked).map((x) => x?.module)).size, waiting: rows(d.waiting).length } } : {}) };
    case 'run_error':
      return { ...run, status: 'error', message: String(d.message || '') };
    default:
      return run;
  }
}

const CODES = ['error', 'offline', 'blocked', 'rate_limited', 'timeout', 'needs_key', 'not_installed', 'bad_input'];
export const errorCode = (code) => (CODES.includes(code) ? code : 'error');

// stable codes of module messages (X4), with words in `note.<code>`
const NOTES = ['list_missing', 'list_damaged', 'list_unsupported', 'list_outdated', 'not_seen_baltic', 'not_heard_adsb', 'no_result', 'name_only', 'private_not_sent',
  'text_too_long', 'name_too_common', 'partial', 'more_matches', 'recent_only',
  'picture_unsupported', 'picture_heic', 'picture_too_big', 'video_unsupported', 'no_codes', 'code_secret', 'code_wifi', 'code_hidden', 'code_cut', 'codes_more',
  'c2pa_valid', 'c2pa_unknown_signer', 'c2pa_altered', 'c2pa_none', 'c2pa_remote', 'c2pa_older', 'c2pa_uncovered', 'c2pa_time', 'c2pa_draft', 'c2pa_unsupported',
  'looks_alike', 'not_a_name_there', 'other_site', 'no_text', 'link_nothing', 'link_deep', 'chat_unsupported', 'chat_archive', 'chat_dates_unknown', 'chat_damaged', 'chat_stopped', 'link_secret', 'text_secret', 'ocr_lang_missing',
  'posts_opted_out', 'posts_not_read', 'copy_of_account', 'shared_certificate', 'business_invalid', 'business_not_asked'];
export const knownNote = (code) => NOTES.includes(code);
// codes whose sentence holds values: they are taken out of the English message of the module (modules/media/_notes.py)
const VALUES = {
  link_target: /address at (?<host>\S+?)\. It/, link_sharer: /received it: (?<names>.+)\. Remove/, link_tracking: /tracking: (?<names>.+)$/,
  chat_summary: /^(?<messages>\d+) messages, (?<people>\d+) people /, chat_period: /^from (?<first>[-\d: ]+) to (?<last>[-\d: ]+) \(/, chat_secret: /^(?<count>\d+) /,
  chat_more: /^(?<left>\d+) .* the (?<kept>\d+) /, chat_more_people: /^(?<left>\d+) .* the (?<kept>\d+) /, chat_long: /^(?<count>\d+) /, chat_unreadable: /^(?<count>\d+) /,
};
const WHEN = /^(?<time>[-\d]+ [\d:]+ UTC): /;
/** Key and values of what a module said, or null when there are no words of ours for it. The values are untrusted text. */
export function noteWords(n) {
  if (knownNote(n.code)) return [`note.${n.code}`, {}];
  const m = (/^link_time_/.test(n.code) && LINK_KINDS.includes(n.code.slice(10)) ? WHEN : VALUES[n.code])?.exec(n.message);
  if (!m) return null;
  const v = Object.fromEntries(Object.entries(m.groups).map(([k, x]) => [k, visible(x)]));
  return [`note.${n.code}`, v];
}
// what the signature check says, stronger than "done": the sign in front of its line
const SIGNS = { c2pa_altered: 'attention', c2pa_unknown_signer: 'info', c2pa_none: 'info' };
export const signOf = (notes) => SIGNS[rows(notes).find((n) => n?.code in SIGNS)?.code] || '';
/** The file does not match its signature: said beside the name of the file. */
export const altered = (run) => Object.values(run.checks).some((c) => c.notes.some((n) => n.code === 'c2pa_altered'));
const LISTS_CHECK = 'person.sanctions';
// the file is simply not of the kind that this check reads: not looked at, and nothing is missing because of it
const NOT_MEANT = ['chat_unsupported', 'chat_archive', 'other_site'];
const NOT_ASKED = ['not_a_name_there', 'business_invalid', 'business_not_asked', 'private_not_sent', 'text_too_long', 'name_too_common'];
const UNREAD = ['picture_heic', 'picture_too_big', 'c2pa_draft'];           // there is something, but it could not be read
const ORDER = ['failed', 'not_checked', 'found', 'nothing', 'facts'];
const rows = (v) => (Array.isArray(v) ? v : []);

const NO_LIST = ['list_missing', 'list_damaged', 'list_unsupported'];

/** A finished check that did not (fully) look: never shown as passed. "partial" counts only when
 *  nothing was found; with finds it says that there may be more. */
const PICTURE = /\.(jpe?g|png|gif|webp|tiff?|heic|heif|bmp|avif|svg|psd|raw|dng|cr2|nef|arw|jxl)$/i;
const VIDEO = /\.(mp4|m4v|mov|avi|mkv|webm|flv|wmv|mpe?g|3gp|ts|mts|ogv|vob)$/i;
/** `name`: the file. A text that is no picture misses nothing; a picture or video that cannot be read does. */
const notMeant = (notes, name = '') => rows(notes).some((n) => NOT_MEANT.includes(n?.code)
  || (name && ((n?.code === 'picture_unsupported' && !PICTURE.test(name)) || (n?.code === 'video_unsupported' && !VIDEO.test(name)))));
export const notesIncomplete = (notes, outcome, name) => (['not_checked', 'failed'].includes(outcome) && !(outcome === 'not_checked' && notMeant(notes, name)))
  || rows(notes).some((n) => [...NO_LIST, ...NOT_ASKED, ...UNREAD, ...(outcome === 'found' ? [] : ['partial'])].includes(n?.code));

/**
 * What every check of a run came to: `state` is found | facts (only details of the input) | nothing |
 * not_checked | failed; `incomplete` when something was not looked at. A check without a word of its
 * own end was not done.
 */
export function checkResults(run) {
  const name = run.entity?.type === 'file' ? String(run.entity.value || '') : '';
  return Object.entries(run.checks).map(([module, c]) => {
    const has = (...codes) => c.notes.some((n) => codes.includes(n.code));
    const noLists = c.lists ? !rows(c.lists.lists).length : has(...NO_LIST);
    let state = 'nothing';
    if (c.state === 'failed') state = 'failed';
    else if (c.state !== 'done') state = 'not_checked';
    else if (c.outcome === 'not_checked' || (!c.n && notMeant(c.notes, name)) || (!c.n && has(...UNREAD))) state = 'not_checked';
    else if (c.n) state = 'found';
    else if (c.outcome === 'nothing') state = 'nothing';
    else if (noLists || has(...NOT_ASKED)) state = 'not_checked';
    else if (c.facts && !c.lists && !has('no_result')) state = 'facts';
    const incomplete = state === 'failed' || (state === 'not_checked' && !(c.state === 'done' && notMeant(c.notes, name))) || notesIncomplete(c.notes, c.n ? 'found' : '', name) || rows(c.lists?.not_checked).length > 0;
    return { module, ...c, state, incomplete, sign: signOf(c.notes) };
  }).sort((a, b) => (b.sign === 'attention') - (a.sign === 'attention') || ORDER.indexOf(a.state) - ORDER.indexOf(b.state));
}

/** {f: distinct finds, e: checks not (fully) done, z: checks that found nothing}. */
export function totals(runs) {
  const all = runs.flatMap(checkResults);
  return { f: new Set(runs.flatMap((r) => r.found)).size, e: all.filter((c) => c.incomplete).length,
    z: all.filter((c) => c.state === 'nothing' && !c.incomplete).length };
}

/**
 * What the investigator must know about an ended run: 'nothing_to_run', 'offline' (nothing was
 * collected), 'offline_partly', 'failed', or null when a short message is enough.
 */
export function runNotice(run) {
  if (run.status === 'nothing_to_run') return 'nothing_to_run';
  if (run.status === 'cancelled') return null;
  if (run.codes.offline) return run.codes.offline >= run.modules_total && !run.found.length ? 'offline' : 'offline_partly';
  return run.status === 'error' ? 'failed' : null;
}

export function elapsed(seconds) {
  const s = Math.max(0, Math.floor(Number(seconds) || 0));
  const pad = (n) => String(n).padStart(2, '0');
  return s < 3600 ? `${Math.floor(s / 60)}:${pad(s % 60)}`
    : `${Math.floor(s / 3600)}:${pad(Math.floor((s % 3600) / 60))}:${pad(s % 60)}`;
}

/** What a run was about, by its name. A run that goes on from an item has the id of that item as its input: never shown raw. */
export function runName(run) {
  if (typeof run.entity?.value === 'string' && run.entity.value && run.input === run.entity.id) return run.entity.value;
  const id = run.entity?.id || run.entity_id;
  return id && run.input === id ? String(id).split(':').slice(1).join(':') : inputName(run.input);
}

/** What a job is about: the name of the file, what was typed, or the item it goes on from. */
export const jobName = (job) => inputName(job.name || job.body?.input || String(job.body?.entity_id || '').split(':').slice(1).join(':'));

/** Other ways to write a user name that people use for the same account: without or with another separator, without the numbers at the end. */
export function spellings(name) {
  const parts = String(name).split(/[._-]+/).filter(Boolean);
  const bare = String(name).replace(/[\d._-]+$/, '');
  return [...new Set([...(parts.length > 1 ? [parts.join(''), parts.join('_'), parts.join('.')] : []), ...(bare.length > 2 ? [bare] : [])])].filter((x) => x !== name).slice(0, 3);
}

/** The checks of a run that found no connection, once more: for a run that this window did not start. */
export function retryJob(caseName, run) {
  const names = Object.entries(run.checks).filter(([, c]) => c.state === 'failed' && c.code === 'offline').map(([m]) => m);
  return run.entity?.id && names.length ? { case: caseName, kind: 'pivot', body: { entity_id: run.entity.id, modules: names, level_max: 'passive' } } : null;
}

/** Last part of a path-like run input: the name of an added file, not where it is stored. */
export function inputName(input) {
  const s = String(input || '');
  return /^(\/|~\/|\.{1,2}\/|file:)/.test(s) ? s.split('/').pop() || s : s;
}

const IMAGE = /\.(jpe?g|png|gif|webp|tiff?|heic|heif|bmp|avif)$/i;
/** Type of an explicit local path, or null (same syntax as core/case.py). */
export function localPathType(text) {
  if (!/^(\/|~\/|\.{1,2}\/|file:)/.test(text)) return null;
  return IMAGE.test(text) ? 'image' : 'file';
}

/** One result for the runs of a queue (added files, retries). A skipped run is not a stopped queue. */
export function mergeRuns(runs) {
  const codes = {};
  for (const r of runs) for (const [k, n] of Object.entries(r.codes)) codes[k] = (codes[k] || 0) + n;
  const sum = (k) => runs.reduce((n, r) => n + r[k], 0);
  const has = (s) => runs.find((r) => r.status === s);
  return { ...runs.at(-1), codes, modules_total: sum('modules_total'), errors: sum('errors'),
    found: [...new Set(runs.flatMap((r) => r.found))],
    status: has('error') ? 'error' : runs.at(-1).status === 'cancelled' ? 'cancelled' : runs.every((r) => r.status === 'nothing_to_run') ? 'nothing_to_run' : 'ok',
    message: has('error')?.message };
}
