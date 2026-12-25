import { useCallback, useEffect, useState } from 'react';
import { api, path } from './api.js';
import { useLoad } from './load.js';

/** All guides in the language of the screen; [] while loading or when there are none. */
export function useGuides(lang) {
  const { data, error, loading } = useLoad(`/api/guides?lang=${lang === 'ko' ? 'ko' : 'en'}`, []);
  return { list: Array.isArray(data) ? data : [], error, loading: loading && !data };
}

/** Guides that start from one of `types`, the kinds a start tile stands for. */
export const guidesFor = (list, types) => list.filter((g) => (g.start_types || []).some((x) => types.includes(x)));

/** {n, total, next}: ticked steps, all steps, and the first one that is not ticked. */
export function guideState(guide, ticks) {
  const steps = guide.steps || [];
  const left = steps.filter((s) => !ticks?.[s.id]?.done);
  return { n: steps.length - left.length, total: steps.length, next: left[0]?.id || null };
}

/** Ticks of the case. `tick` shows the change at once and takes it back when it could not be saved. */
export function useTicks(caseName) {
  const [st, setSt] = useState({ for: null, ticks: null, error: false });
  useEffect(() => {
    setSt({ for: caseName, ticks: null, error: false });
    if (!caseName) return undefined;
    const ctl = new AbortController();
    api.get(path.guides(caseName), { signal: ctl.signal })
      .then((ticks) => setSt({ for: caseName, ticks: ticks || {}, error: false }))
      .catch((e) => { if (e.name !== 'AbortError') setSt({ for: caseName, ticks: null, error: true }); });
    return () => ctl.abort();
  }, [caseName]);
  const tick = useCallback(async (guide, step, done) => {
    const put = (v) => setSt((s) => (s.for !== caseName ? s : { ...s, ticks: { ...s.ticks, [guide]: { ...s.ticks?.[guide], [step]: { done: v } } } }));
    put(done);
    try {
      await api.put(path.guideStep(caseName, guide, step), { done });
    } catch (e) {
      put(!done);
      throw e;
    }
  }, [caseName]);
  return { ...st, tick };
}
