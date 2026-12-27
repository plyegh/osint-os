// Text that was typed and not saved yet (contract 0.9.0, D7). It survives choosing another item, another page and the end
// of a run. In the memory of this window only: it may hold personal data, so it is never written to the disk.
import { useCallback, useState } from 'react';

const kept = new Map();          // 'kind\ncase\nitem' -> value
const open = new Set();          // things that keep their text themselves, e.g. 'report\ncase'

/** Case -> the conversation shown in the AI panel. Nothing in it is lost work, so nobody is asked about it. */
export const chats = new Map();

export const draftKey = (kind, caseName, item = '') => `${kind}\n${caseName}\n${item}`;
export const readDraftText = (key) => kept.get(key);
/** '' or null: nothing to keep. */
export function keepDraft(key, value) {
  if (value === '' || value === null || value === undefined) kept.delete(key); else kept.set(key, value);
}
/** `on`: something of `key` is not saved yet, wherever its text is. */
export function markUnsaved(key, on) { if (on) open.add(key); else open.delete(key); }
export const anyDraft = () => kept.size > 0 || open.size > 0;
/** The case is gone, or one item of it: nothing can be saved there any more. */
export function dropDrafts(caseName, item = null) {
  if (item === null) chats.delete(caseName);
  for (const all of [kept, open]) {
    for (const key of [...all.keys()]) {
      const [, name, id] = key.split('\n');
      if (name === caseName && (item === null || id === item)) all.delete(key);
    }
  }
}

/** [value, set, saved]: like useState, but the value belongs to `key`. `saved(sent)` forgets it, unless it was changed since. */
export function useDraftOf(key, empty = '') {
  const [, again] = useState(0);
  const value = kept.has(key) ? kept.get(key) : empty;
  const set = useCallback((next) => { keepDraft(key, typeof next === 'function' ? next(kept.has(key) ? kept.get(key) : empty) : next); again((n) => n + 1); }, [key, empty]);
  const saved = useCallback((sent) => { if (kept.get(key) === sent) kept.delete(key); again((n) => n + 1); }, [key]);
  return [value, set, saved];
}
