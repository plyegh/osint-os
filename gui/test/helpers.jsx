import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { I18nContext, translate } from '../src/lib/i18n.js';

globalThis.IS_REACT_ACT_ENVIRONMENT = true;

/** Render `el` in `lang`; returns the host element and an unmount function. */
export async function mount(el, lang = 'en') {
  const host = document.body.appendChild(document.createElement('div'));
  const root = createRoot(host);
  await act(async () => root.render(<I18nContext.Provider value={{ lang, t: (k, p) => translate(lang, k, p) }}>{el}</I18nContext.Provider>));
  return { host, done: async () => { await act(async () => root.unmount()); host.remove(); } };
}

export const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json' } });
export const tick = (ms = 0) => act(async () => { await new Promise((r) => { setTimeout(r, ms); }); });
export const click = (el) => act(async () => { el.click(); });

export async function type(input, value) {
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
  });
}
export const key = (el, k, init = {}) => act(async () => { el.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true, ...init })); });
