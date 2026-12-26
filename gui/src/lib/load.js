import { useEffect, useState } from 'react';
import { api } from './api.js';
import { problem } from './errors.js';
import { useT } from './i18n.js';

/** GET `url`, again whenever `deps` change; the last data stays visible while reloading. `error`: a sentence, then there
 *  is no data and nothing may be said about it; `retry` asks again. */
export function useLoad(url, deps) {
  const { t } = useT();
  const [n, setN] = useState(0);
  const [st, setSt] = useState({ data: null, error: null, loading: true });
  useEffect(() => {
    if (!url) return undefined;
    const ctl = new AbortController();
    setSt((s) => ({ ...s, data: s.url === url ? s.data : null, url, loading: true }));      // never the data of another case
    api.get(url, { signal: ctl.signal })
      .then((data) => setSt({ url, data, error: null, loading: false }))
      .catch((e) => { if (e.name !== 'AbortError') setSt({ url, data: null, error: e, loading: false }); });
    return () => ctl.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [url, n, ...deps]);
  return { ...st, error: st.error && problem(st.error, t), retry: () => setN((x) => x + 1) };
}
