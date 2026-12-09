import { useEffect, useState } from 'react';
import { api, path } from '../lib/api.js';
import { useT } from '../lib/i18n.js';
import { formatSize, formatTs, middle, shortHash, visible } from '../lib/safe.js';
import { EmptyState, EntityChip, HashText, LevelBadge } from './common.jsx';

function useLoad(url, deps) {
  const [st, setSt] = useState({ data: null, error: null, loading: true });
  useEffect(() => {
    if (!url) return undefined;
    const ctl = new AbortController();
    setSt((s) => ({ ...s, loading: true }));
    api.get(url, { signal: ctl.signal })
      .then((data) => setSt({ data, error: null, loading: false }))
      .catch((e) => { if (e.name !== 'AbortError') setSt({ data: null, error: e.message, loading: false }); });
    return () => ctl.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [url, ...deps]);
  return st;
}

/** Download through a normal navigation; the shell turns it into a save dialog (attachment). */
function DownloadLink({ href, children }) {
  return <a className="btn secondary small" href={href} download rel="noopener noreferrer">{children}</a>;
}

export function EvidencePage({ caseName, version, focusSha, onSelectEntity, onOpenExternal, utc }) {
  const { t } = useT();
  const { data, error, loading } = useLoad(`/api/cases/${encodeURIComponent(caseName)}/evidence`, [version]);
  const [sel, setSel] = useState(focusSha || null);
  const [q, setQ] = useState('');
  const [verify, setVerify] = useState({});
  useEffect(() => { if (focusSha) setSel(focusSha); }, [focusSha]);
  const rows = (data || []).filter((e) => !q || [e.sha256, e.module, e.url, e.content_type].join(' ').toLowerCase().includes(q.toLowerCase()))
    .slice().reverse();
  const cur = (data || []).find((e) => e.sha256 === sel);
  const doVerify = async (sha) => {
    setVerify((v) => ({ ...v, [sha]: 'busy' }));
    try {
      const r = await api.get(`${path.evidence(caseName, sha)}/verify`);
      setVerify((v) => ({ ...v, [sha]: r.ok ? 'ok' : 'bad' }));
    } catch {
      setVerify((v) => ({ ...v, [sha]: 'bad' }));
    }
  };
  return (
    <div className="page split">
      <div className="split-main">
        <div className="page-head"><h1>{t('ev.title')}</h1>
          <input type="search" className="input search" placeholder={t('ev.filter')} aria-label={t('ev.filter')} value={q}
            onChange={(e) => setQ(e.target.value)} /></div>
        {error && <p className="inline-error">{visible(error)}</p>}
        {loading && !data ? <div className="skeleton block" /> : rows.length === 0 ? <EmptyState title={t('ev.empty')} /> : (
          <table className="data-table">
            <thead><tr><th scope="col">{t('ev.sha')}</th><th scope="col">{t('ev.module')}</th><th scope="col">{t('ev.source')}</th>
              <th scope="col">{t('ev.type')}</th><th scope="col">{t('ev.size')}</th><th scope="col">{t('ev.retrieved')}</th></tr></thead>
            <tbody>
              {rows.map((e) => (
                <tr key={e.sha256} className={sel === e.sha256 ? 'selected' : ''} aria-selected={sel === e.sha256}>
                  <td><button type="button" className="link-btn mono" onClick={() => setSel(e.sha256)} title={e.sha256}>{shortHash(e.sha256)}</button></td>
                  <td className="mono small">{visible(e.module)}</td>
                  <td className="mono small" title={visible(e.url)}>{middle(e.url, 48)}</td>
                  <td className="small">{visible(e.content_type)}</td>
                  <td className="small nowrap">{formatSize(e.size)}</td>
                  <td className="small nowrap">{formatTs(e.retrieved_at, utc)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      <aside className="split-side" aria-label={t('ev.title')}>
        {!cur ? <p className="muted">{t('ev.select')}</p> : (
          <div className="ev-detail">
            <h2>{t('ev.sha')}</h2>
            <p className="mono wrap">{cur.sha256}</p>
            <HashText sha={cur.sha256} />
            <dl className="kv">
              <dt>{t('ev.module')}</dt><dd className="mono">{visible(cur.module)}</dd>
              <dt>{t('ev.source')}</dt><dd className="mono wrap">{visible(cur.url)}
                {cur.url && <button type="button" className="btn ghost small" onClick={() => onOpenExternal(cur.url)}>{t('common.open')}</button>}</dd>
              <dt>{t('ev.type')}</dt><dd>{visible(cur.content_type)}</dd>
              <dt>{t('ev.size')}</dt><dd>{formatSize(cur.size)}</dd>
              <dt>{t('ev.retrieved')}</dt><dd>{formatTs(cur.retrieved_at, utc)}</dd>
            </dl>
            <div className="row">
              <button type="button" className="btn secondary small" onClick={() => doVerify(cur.sha256)} disabled={verify[cur.sha256] === 'busy'}>{t('ev.verify')}</button>
              <DownloadLink href={path.evidence(caseName, cur.sha256)}>{t('ev.save')}</DownloadLink>
            </div>
            {verify[cur.sha256] === 'ok' && <p className="ok-text" role="status">{t('ev.verifyOk')}</p>}
            {verify[cur.sha256] === 'bad' && <p className="inline-error" role="status">{t('ev.verifyBad')}</p>}
            <h3>{t('ev.linked')}</h3>
            <ul className="plain">
              {(cur.entity_ids || []).map((id) => {
                const [ty, ...rest] = id.split(':');
                return <li key={id}><EntityChip type={ty} value={rest.join(':')} onClick={() => onSelectEntity(id)} /></li>;
              })}
            </ul>
          </div>
        )}
      </aside>
    </div>
  );
}

function actorBadge(actor) {
  const a = String(actor || '');
  const cls = a.startsWith('ai:') || a.startsWith('mcp:') ? 'actor-ai' : 'actor-human';
  const label = a.startsWith('ai:') ? `AI · ${a.slice(3)}` : a.startsWith('mcp:') ? `MCP · ${a.slice(4)}` : a;
  return <span className={`actor-badge ${cls}`}>{visible(label)}</span>;
}

export function TimelinePage({ caseName, version, utc }) {
  const { t } = useT();
  const tl = useLoad(`/api/cases/${encodeURIComponent(caseName)}/timeline`, [version]);
  const au = useLoad(`/api/cases/${encodeURIComponent(caseName)}/audit?limit=500`, [version]);
  const [actor, setActor] = useState('');
  const items = (tl.data || []).slice().reverse();
  const entries = (au.data?.entries || []).slice().reverse();
  const actors = [...new Set(entries.map((e) => e.actor))].sort();
  const verify = au.data?.verify;
  return (
    <div className="page page-narrow">
      <h1>{t('tl.title')}</h1>
      {verify && (verify.ok
        ? <div className="banner ok">✓ {t('tl.auditOk', { n: au.data.count })}</div>
        : <div className="banner danger" role="alert">✕ {t('tl.auditBad', { msg: visible(verify.message) })}</div>)}
      {au.error && <div className="banner danger">{visible(au.error)}</div>}
      {items.length === 0 && !tl.loading ? <EmptyState title={t('tl.empty')} /> : (
        <ol className="timeline">
          {items.map((it, i) => (
            <li key={`${it.ts}-${i}`} className={`tl-item tl-${it.kind.replace('.', '-')}`}>
              <span className="muted small nowrap">{formatTs(it.ts, utc)}</span>
              {it.kind === 'run' && <span>run <span className="mono">{String(it.run_id).slice(0, 8)}</span> · {actorBadge(it.actor)} · <LevelBadge level={it.level_max} /> · <span className="mono">{middle(it.input, 48)}</span> · {visible(it.status)}</span>}
              {it.kind.startsWith('module.') && <span className="indent"><span className="mono">{visible(it.module)}</span> · {it.kind === 'module.error' ? <span className="inline-error">✕ {visible(it.message)}</span> : it.kind.slice(7)}</span>}
              {it.kind === 'evidence' && <span className="indent">evidence <span className="mono">{shortHash(it.sha256)}</span> · {visible(it.module)}</span>}
              {it.kind === 'note' && <span>note · {actorBadge(it.actor)} · <span className="mono">{middle(it.entity_id, 40)}</span></span>}
            </li>
          ))}
        </ol>
      )}
      <h2>{t('tl.audit')}</h2>
      <label className="sr-only" htmlFor="actor-filter">{t('tl.actor')}</label>
      <select id="actor-filter" className="input" value={actor} onChange={(e) => setActor(e.target.value)}>
        <option value="">{t('tl.allActors')}</option>
        {actors.map((a) => <option key={a} value={a}>{a}</option>)}
      </select>
      <table className="data-table">
        <thead><tr><th scope="col">#</th><th scope="col">{t('tl.time')}</th><th scope="col">{t('tl.actor')}</th><th scope="col">{t('tl.action')}</th><th scope="col">{t('tl.result')}</th></tr></thead>
        <tbody>
          {entries.filter((e) => !actor || e.actor === actor).slice(0, 500).map((e) => (
            <tr key={e.seq}><td className="mono small">{e.seq}</td><td className="small nowrap">{formatTs(e.ts, utc)}</td>
              <td>{actorBadge(e.actor)}</td><td className="mono small">{visible(e.action)}</td><td className="small">{visible(e.result)}</td></tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ReportsPage({ caseName, utc }) {
  const { t } = useT();
  const [fmt, setFmt] = useState('html');
  const [st, setSt] = useState({ state: 'idle' });
  const [n, setN] = useState(0);
  const prev = useLoad(`/api/cases/${encodeURIComponent(caseName)}/reports`, [n]);
  const run = async () => {
    setSt({ state: 'busy' });
    try {
      const r = await api.post(`/api/cases/${encodeURIComponent(caseName)}/report`, { format: fmt });
      setSt({ state: 'ok', r });
      setN((x) => x + 1);
    } catch (e) {
      setSt({ state: 'error', msg: e.message });
    }
  };
  return (
    <div className="page page-narrow">
      <h1>{t('rep.title')}</h1>
      <p className="muted">{t('rep.hint')}</p>
      <fieldset className="radio-row">
        <legend>{t('rep.format')}</legend>
        {[['html', 'HTML'], ['md', 'Markdown'], ['json', 'JSON']].map(([v, label]) => (
          <label key={v} className="radio"><input type="radio" name="fmt" value={v} checked={fmt === v} onChange={() => setFmt(v)} /> {label}</label>
        ))}
      </fieldset>
      <button type="button" className="btn primary" onClick={run} disabled={st.state === 'busy'}>{t('rep.export')}</button>
      {st.state === 'busy' && <p role="status">{t('rep.building')}</p>}
      {st.state === 'error' && <p className="inline-error" role="alert">{t('rep.failed', { msg: visible(st.msg) })}</p>}
      {st.state === 'ok' && (
        <div className="banner ok" role="status">
          <p>{t('rep.saved', { path: visible(st.r.path) })} · {formatSize(st.r.size)}</p>
          <p>SHA-256 <HashText sha={st.r.sha256} /></p>
          <DownloadLink href={st.r.url}>{t('ev.save')}</DownloadLink>
        </div>
      )}
      <h2>{t('rep.previous')}</h2>
      <ul className="plain">
        {(prev.data || []).slice().reverse().map((r) => (
          <li key={r.name} className="row"><span className="mono">{visible(r.name)}</span>
            <span className="muted small">{formatSize(r.size)} · {formatTs(r.mtime, utc)}</span>
            <DownloadLink href={`/api/cases/${encodeURIComponent(caseName)}/reports/${encodeURIComponent(r.name)}`}>{t('ev.save')}</DownloadLink></li>
        ))}
      </ul>
    </div>
  );
}
