import { useEffect, useState } from 'react';
import { api } from './api.js';

/** GET `url`, again whenever `deps` change; the last data stays visible while reloading. */
export function useLoad(url, deps) {
  const [st, setSt] = useState({ data: null, error: null, loading: true });
  useEffect(() => {
    if (!url) return undefined;
    const ctl = new AbortController();
    setSt((s) => ({ ...s, data: s.url === url ? s.data : null, url, loading: true }));      // never the data of another case
    api.get(url, { signal: ctl.signal })
      .then((data) => setSt({ url, data, error: null, loading: false }))
      .catch((e) => { if (e.name !== 'AbortError') setSt({ url, data: null, error: e.message, loading: false }); });
    return () => ctl.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [url, ...deps]);
  return st;
}
