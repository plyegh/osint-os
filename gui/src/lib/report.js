// Options of the report (contract G3). The ids are those of core/report.py; anything else is refused there.
import { useCallback, useEffect, useRef, useState } from 'react';
import { api, path } from './api.js';

export const SECTIONS = ['summary', 'findings', 'unchecked', 'notes', 'changes', 'evidence', 'method'];
export const APPENDIX = ['values', 'log'];
export const MASKS = ['phones', 'emails', 'names'];

const only = (list, known, usual) => (Array.isArray(list) ? known.filter((x) => list.includes(x)) : usual);
const text = (v) => (typeof v === 'string' ? v : '');

/** What the server sent, as the form needs it: known ids only, in the order of the report. */
export const readDraft = (d) => ({ title: text(d?.title), author: text(d?.author), summary: text(d?.summary),
  sections: only(d?.sections, SECTIONS, SECTIONS), appendix: only(d?.appendix, APPENDIX, []), mask: only(d?.mask, MASKS, []) });

/** The list with `id` switched on or off, in the order of `known`. */
export const toggled = (known, list, id) => known.filter((x) => (x === id ? !list.includes(x) : list.includes(x)));

export const SAVE_AFTER = 800;

/** Most characters the server takes (docs/contracts/studio-api.md). A longer text stays in the field and is said to be too long. */
export const LIMITS = { title: 120, author: 120, summary: 100_000 };
export const textLength = (s) => [...s].length;            // as the server counts: an emoji is one
export const tooLong = (draft) => Object.keys(LIMITS).filter((k) => textLength(draft?.[k] || '') > LIMITS[k]);

const WHY = { 404: 'gone', 409: 'damaged', 413: 'refused', 422: 'refused', 503: 'busy', 507: 'space' };
/** Why the server did not do it: the end of a key `rep.why.*`. No status: it did not answer at all. */
export const reason = (e) => (e?.status === undefined ? 'noAnswer' : e.code === 'mask_timeout' ? 'mask' : WHY[e.status] || 'other');

// what could not be saved, by case: it is there again when the page is opened again
const kept = new Map();

/** The draft of one case (mount it anew for another one), saved by itself. `state`: loading | failed | idle | saving | saved | unsaved,
 *  then `why` is a `reason` or `long`. `onKept(false)`: the page was left and the
 *  draft is only in this window; `onKept(true)`: what was only here is saved now. */
export function useDraft(caseName, onKept) {
  const [draft, setDraft] = useState(null);
  const [state, setState] = useState('loading');
  const [why, setWhy] = useState('');
  const [n, setN] = useState(0);
  const cur = useRef(null);
  const waiting = useRef(null);          // {timer, value}: typed, not sent yet
  const line = useRef(Promise.resolve(true));      // one after the other: an older text must not win
  const here = useRef(true);
  const told = useRef(onKept);
  told.current = onKept;

  /** Sends what is waiting; resolves to true when everything is saved. */
  const flush = useCallback(() => {
    const w = waiting.current;
    if (!w) return line.current;
    clearTimeout(w.timer);
    waiting.current = null;
    line.current = line.current.then(async () => {
      const long = tooLong(w.value);
      try {
        // what is too long is left out, so that it does not stop the rest
        await api.put(path.reportDraft(caseName), Object.fromEntries(Object.entries(w.value).filter(([k]) => !long.includes(k))));
        if (long.length) kept.set(caseName, w.value); else if (kept.delete(caseName)) told.current?.(true);
        if (here.current && !waiting.current) { setState(long.length ? 'unsaved' : 'saved'); setWhy(long.length ? 'long' : ''); }
        return !long.length;
      } catch (e) {
        kept.set(caseName, w.value);
        if (!waiting.current) waiting.current = { value: w.value };       // the retry button sends it again
        if (here.current) { setState('unsaved'); setWhy(reason(e)); }
        return false;
      }
    });
    return line.current;
  }, [caseName]);

  useEffect(() => {
    here.current = true;
    setDraft(null);
    setState('loading');
    const ctl = new AbortController();
    const show = (d) => { cur.current = d; setDraft(d); setState('idle'); };
    if (kept.has(caseName)) {              // newer than what the server has: shown, and tried again
      show(kept.get(caseName));
      setState('saving');
      waiting.current = { value: cur.current };
      flush();
    } else {
      line.current.then(() => api.get(path.reportDraft(caseName), { signal: ctl.signal })).then((d) => show(readDraft(d)))
        .catch((e) => { if (e.name !== 'AbortError') setState('failed'); });
    }
    return () => { here.current = false; ctl.abort(); flush().then((ok) => { if (!ok) told.current?.(false); }); };
  }, [caseName, n, flush]);

  const change = useCallback((patch) => {
    const value = { ...cur.current, ...patch };
    clearTimeout(waiting.current?.timer);
    waiting.current = { value, timer: setTimeout(flush, SAVE_AFTER) };
    cur.current = value;
    setDraft(value);
    setState('saving');
  }, [flush]);
  return { draft, state, why, change, flush, reload: () => setN((x) => x + 1) };
}
