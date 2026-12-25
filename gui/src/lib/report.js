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

/** The draft of one case (mount it anew for another one), saved by itself. `state`: loading | failed | idle | saving | saved | unsaved. */
export function useDraft(caseName) {
  const [draft, setDraft] = useState(null);
  const [state, setState] = useState('loading');
  const [n, setN] = useState(0);
  const cur = useRef(null);
  const waiting = useRef(null);          // {timer, value}: typed, not sent yet
  const line = useRef(Promise.resolve(true));      // one after the other: an older text must not win
  const here = useRef(true);

  /** Sends what is waiting; resolves to true when everything is saved. */
  const flush = useCallback(() => {
    const w = waiting.current;
    if (!w) return line.current;
    clearTimeout(w.timer);
    waiting.current = null;
    line.current = line.current.then(async () => {
      try {
        await api.put(path.reportDraft(caseName), w.value);
        if (here.current && !waiting.current) setState('saved');
        return true;
      } catch {
        if (!waiting.current) waiting.current = { value: w.value };       // the retry button sends it again
        if (here.current) setState('unsaved');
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
    line.current.then(() => api.get(path.reportDraft(caseName), { signal: ctl.signal }))
      .then((d) => { cur.current = readDraft(d); setDraft(cur.current); setState('idle'); })
      .catch((e) => { if (e.name !== 'AbortError') setState('failed'); });
    return () => { here.current = false; ctl.abort(); flush(); };
  }, [caseName, n, flush]);

  const change = useCallback((patch) => {
    const value = { ...cur.current, ...patch };
    clearTimeout(waiting.current?.timer);
    waiting.current = { value, timer: setTimeout(flush, SAVE_AFTER) };
    cur.current = value;
    setDraft(value);
    setState('saving');
  }, [flush]);
  return { draft, state, change, flush, reload: () => setN((x) => x + 1) };
}
