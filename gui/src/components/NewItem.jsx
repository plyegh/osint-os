import { useEffect, useRef, useState } from 'react';
import { api, path } from '../lib/api.js';
import { useT } from '../lib/i18n.js';
import { asType, hintKey } from '../lib/input.js';
import { visible } from '../lib/safe.js';
import '../lib/strings-pages.js';
import { typeLabel } from '../lib/visual.js';
import { typeMenu } from './Omni.jsx';

const FILES = ['file', 'image'];               // these are added as files
export const typable = (types) => types.filter((x) => !FILES.includes(x));

/** A value typed by the investigator and its type: recognised, until the type is chosen by hand.
 *  `likely`: types to prefer, and the first one stands when nothing is recognised. */
export function useNewItem(likely = []) {
  const [value, setText] = useState('');
  const [type, setTypeState] = useState('');
  const [cands, setCands] = useState([]);
  const byHand = useRef(false);
  const wanted = useRef(likely);
  const text = value.trim();
  useEffect(() => {
    if (!text) return undefined;
    const ctl = new AbortController();
    const id = setTimeout(() => api.get(`/api/detect?q=${encodeURIComponent(text)}`, { signal: ctl.signal }).then((l) => {
      const list = (Array.isArray(l) ? l : []).filter((c) => typable([c.type]).length);
      setCands(list);
      // an identity or payment number is stored only when a person says what it is
      if (!byHand.current) setTypeState(list.some((c) => c.sensitive) ? '' : (list.find((c) => wanted.current.includes(c.type)) || list[0])?.type || wanted.current[0] || '');
    }).catch(() => {}), 200);
    return () => { clearTimeout(id); ctl.abort(); };
  }, [text]);
  return { text, value, setValue: setText, type, setType: (x) => { byHand.current = true; setTypeState(x); }, cands, ready: !!text && !!type };
}

/** POST of the item; throws an Error whose message is a sentence for the screen. */
export async function saveNewItem(caseName, { type, text }, { note, url }, t) {
  try {
    await api.post(path.entities(caseName), { type, value: asType(type, text), ...(note?.trim() ? { note: note.trim() } : {}), ...(url?.trim() ? { source_url: url.trim() } : {}) });
  } catch (x) {
    throw new Error(x.code === 'bad_value' ? t(hintKey(type)) : x.code === 'bad_source_url' ? t('found.sourceBad') : t('found.failed', { msg: visible(x.message) }));
  }
}

export function NewItemFields({ item, label, autoFocus, id }) {
  const { t, lang } = useT();
  return (
    <>
      <label htmlFor={`${id}-value`}>{label}</label>
      <input id={`${id}-value`} className="input" data-autofocus={autoFocus || undefined} autoComplete="off" spellCheck={false} maxLength={4096} value={item.value}
        placeholder={t('found.valueHint')} onChange={(e) => item.setValue(e.target.value)} />
      <label htmlFor={`${id}-type`}>{t('found.type')}</label>
      <select id={`${id}-type`} className="input" value={item.type} onChange={(e) => item.setType(e.target.value)}>
        <option value="">{t('found.typePick')}</option>
        {typable(typeMenu(item.cands)).map((x) => <option key={x} value={x}>{typeLabel(x, lang)}</option>)}
      </select>
    </>
  );
}
