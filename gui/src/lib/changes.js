// What a repeated check found different (contract E1), as plain data. Values are UNTRUSTED.
import { jsonText, visible } from './safe.js';

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const plain = (v) => v === null || v === undefined || typeof v !== 'object';
const empty = (v) => v === null || v === undefined || v === '' || (Array.isArray(v) && !v.length);
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
/** A time as in Details ("2026-12-30 00:00"); the zone is said when the source says it. */
const moment = (v) => String(v).replace(/^(\d{4}-\d\d-\d\d)T(\d\d:\d\d)(?::\d\d(?:\.\d+)?)?(Z|\+00:00)?$/, (m, d, h, z) => `${d} ${h}${z ? ' UTC' : ''}`);
const say = (v) => (empty(v) ? '' : plain(v) ? visible(v) : Array.isArray(v) && v.every(plain) ? v.map(visible).join(', ') : jsonText(v, 400));
const MAX = 20;

/** The single values that differ: [{key, was, now}], '' for "nothing"; for lists only what left and what came. */
export function differences(attr, was, now) {
  if (isObj(was) && isObj(now)) {
    return [...new Set([...Object.keys(was), ...Object.keys(now)])].filter((k) => !same(was[k], now[k]))
      .flatMap((k) => differences(k, was[k], now[k])).slice(0, MAX);
  }
  if (Array.isArray(was) && Array.isArray(now) && [...was, ...now].every(plain)) {
    const [gone, came] = [was.filter((x) => !now.includes(x)), now.filter((x) => !was.includes(x))];
    if (gone.length || came.length) return [{ key: attr, was: say(gone), now: say(came), list: true }];
  }
  const [a, b] = [say(was), say(now)].map(moment);
  return [a === b ? { key: attr, was: say(was), now: say(now) } : { key: attr, was: a, now: b }];
}

/** One group per check, newest first: {run_id, watch_id, entity_id, ts, modules, items}; an item is
 *  {id, kind, subject, role, diffs} and holds every value of its subject that is different. */
export function byCheck(changes) {
  const out = new Map();
  for (const c of changes || []) {
    const key = `${c.run_id}|${c.watch_id}`;
    if (!out.has(key)) out.set(key, { run_id: c.run_id, watch_id: c.watch_id, entity_id: c.entity_id, ts: c.ts, modules: [], items: [] });
    const g = out.get(key);
    if (!g.modules.includes(c.module)) g.modules.push(c.module);
    let item = c.kind === 'changed' && g.items.find((x) => x.kind === 'changed' && x.subject === c.subject);
    if (!item) { item = { id: c.id, kind: c.kind, subject: c.subject, role: c.role || '', diffs: [] }; g.items.push(item); }
    if (c.kind === 'changed') item.diffs.push(...differences(c.attr, c.old, c.new));
  }
  return [...out.values()].sort((a, b) => b.ts - a.ts);
}

/** Subject of a change: {id} of an item, or {src, kind, dst} of a connection (core/watch.py, _subject). */
export function subject(text, nodes) {
  const s = String(text || '');
  const m = !nodes.has(s) && /^(.+?) -([a-z_]+)-> (.+)$/s.exec(s);
  return m ? { src: m[1], kind: m[2], dst: m[3] } : { id: s };
}

/** The connection that tied `id` to the watched item: {src, kind, dst, role}, or null when the case does not hold it. */
export function tie(id, watched, kind, edges) {
  if (!kind) return null;
  for (const e of edges.values()) {
    if (e.kind === kind && ((e.src === watched && e.dst === id) || (e.src === id && e.dst === watched))) return e;
  }
  return null;
}

export const splitId = (id) => { const [type, ...rest] = String(id || '').split(':'); return { type, value: rest.join(':') }; };
