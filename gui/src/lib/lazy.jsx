import { useEffect, useState } from 'react';
import { useT } from './i18n.js';

/** A page whose code is loaded when it is opened for the first time. */
export function lazyPage(load) {
  let Ready = null;
  return function LazyPage(props) {
    const { t } = useT();
    const [failed, setFailed] = useState(false);
    const [, setLoaded] = useState(!!Ready);
    const [n, setN] = useState(0);
    useEffect(() => {
      if (Ready) return undefined;
      let live = true;
      load().then((C) => { Ready = C; if (live) setLoaded(true); }).catch(() => { if (live) setFailed(true); });
      return () => { live = false; };
    }, [n]);
    if (Ready) return <Ready {...props} />;
    if (!failed) return <div className="page" aria-busy="true"><div className="skeleton block" /></div>;
    return (
      <div className="page"><div className="error-state" role="alert"><p>{t('page.failed')}</p>
        <button type="button" className="btn secondary" onClick={() => { setFailed(false); setN((x) => x + 1); }}>{t('common.retry')}</button></div></div>
    );
  };
}
