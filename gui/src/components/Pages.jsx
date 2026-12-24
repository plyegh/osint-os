import { useEffect, useState } from 'react';
import { api, path } from '../lib/api.js';
import { useT } from '../lib/i18n.js';
import { useLoad } from '../lib/load.js';
import { moduleTitle } from '../lib/modules.js';
import { formatSize, formatTs, middle, shortHash, visible } from '../lib/safe.js';
import { ActorBadge, EmptyState, EntityChip, EntityIcon, HashText, ImportedNote } from './common.jsx';
import { ExportSection } from './Export.jsx';
import { RunHistory } from './RunLog.jsx';
import { ChangesView } from './Watch.jsx';

/** The item a piece of evidence belongs to: the file or value the analyst knows. */
function evidenceItem(e) {
  const ids = e.entity_ids || [];
  const id = ids.find((x) => /^(file|image):/.test(x)) || ids[0];
  if (!id) return null;
  const [type, ...rest] = id.split(':');
  return { type, value: rest.join(':') };
}

/** Download through a normal navigation; the shell turns it into a save dialog (attachment). */
function DownloadLink({ href, children }) {
  return <a className="btn secondary small" href={href} download rel="noopener noreferrer">{children}</a>;
}

export function EvidencePage({ caseName, version, focusSha, modules, onSelectEntity, onOpenExternal, utc, imported }) {
  const { t, lang } = useT();
  const { data, error, loading } = useLoad(`/api/cases/${encodeURIComponent(caseName)}/evidence`, [version]);
  const [sel, setSel] = useState(focusSha || null);
  const [q, setQ] = useState('');
  const [verify, setVerify] = useState({});
  useEffect(() => { if (focusSha) setSel(focusSha); }, [focusSha]);
  const rows = (data || []).filter((e) => !q || [e.sha256, e.module, moduleTitle(e.module, lang, modules), e.url, e.content_type, ...(e.entity_ids || [])].join(' ').toLowerCase().includes(q.toLowerCase()))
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
        <ImportedNote imported={imported} utc={utc} />
        {error && <p className="inline-error">{visible(error)}</p>}
        {loading && !data ? <div className="skeleton block" /> : rows.length === 0 ? <EmptyState title={t('ev.empty')} /> : (
          <table className="data-table">
            <thead><tr><th scope="col">{t('ev.item')}</th><th scope="col">{t('ev.module')}</th><th scope="col">{t('ev.size')}</th>
              <th scope="col">{t('ev.retrieved')}</th><th scope="col">{t('ev.sha')}</th></tr></thead>
            <tbody>
              {rows.map((e) => {
                const item = evidenceItem(e);
                return (
                  <tr key={e.sha256} className={sel === e.sha256 ? 'selected' : ''} aria-selected={sel === e.sha256}>
                    <td><button type="button" className="link-btn" onClick={() => setSel(e.sha256)} title={visible(item?.value || e.url)}>
                      {item && <EntityIcon type={item.type} size={14} />} {middle(item?.value || e.url || e.note || '—', 44)}</button></td>
                    <td className="small">{visible(moduleTitle(e.module, lang, modules))}</td>
                    <td className="small nowrap">{formatSize(e.size)}</td>
                    <td className="small nowrap">{formatTs(e.retrieved_at, utc)}</td>
                    <td className="mono small nowrap" title={e.sha256}>{shortHash(e.sha256)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
      <aside className="split-side" aria-label={t('ev.title')}>
        {!cur ? <p className="muted">{t('ev.select')}</p> : (
          <div className="ev-detail">
            <h2>{t('ev.sha')}</h2>
            <p className="mono small wrap">{cur.sha256}</p>
            <dl className="kv">
              <dt>{t('ev.module')}</dt><dd>{visible(moduleTitle(cur.module, lang, modules))} <span className="muted mono small">{visible(cur.module)}</span></dd>
              <dt>{t('ev.source')}</dt><dd className="mono wrap">{visible(cur.url) || '—'}
                {/^https?:/i.test(cur.url || '') && <button type="button" className="btn ghost small" onClick={() => onOpenExternal(cur.url)}>{t('common.open')}</button>}</dd>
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

const TABS = ['runs', 'changes', 'audit'];
/** What was done, one row per run and day (ux 22), what repeated checks found different, and the audit log. */
export function TimelinePage({ caseName, version, modules, utc, tab: asked, setTab, imported, ...changes }) {
  const { t } = useT();
  const tab = TABS.includes(asked) ? asked : 'runs';
  const news = (changes.watches?.list || []).reduce((n, w) => n + (w.unseen || 0), 0);
  const tabBtn = (id) => (
    <button key={id} type="button" role="tab" aria-selected={tab === id} className={tab === id ? 'on' : ''} onClick={() => setTab(id)}>{t(`tl.${id}`)}
      {id === 'changes' && news > 0 && <span className="count-badge">{news}</span>}</button>
  );
  return (
    <div className="page page-narrow">
      <h1>{t('tl.title')}</h1>
      <ImportedNote imported={imported} utc={utc} />
      <div className="tabs" role="tablist" aria-label={t('tl.title')}>{TABS.map(tabBtn)}</div>
      {tab === 'runs' ? <RunHistory caseName={caseName} version={version} modules={modules} utc={utc} imported={imported} notes />
        : tab === 'changes' ? <ChangesView caseName={caseName} version={version} modules={modules} utc={utc} {...changes} />
        : <AuditLog caseName={caseName} version={version} utc={utc} imported={imported} />}
    </div>
  );
}

function AuditLog({ caseName, version, utc, imported }) {
  const { t } = useT();
  const au = useLoad(`/api/cases/${encodeURIComponent(caseName)}/audit?limit=500`, [version]);
  const [actor, setActor] = useState('');
  const entries = (au.data?.entries || []).slice().reverse();
  // entries older than the one of the import came with the file; their order is part of the hash chain
  const came = imported ? entries.find((e) => e.action === 'case.import')?.seq || 0 : 0;
  const actors = [...new Set(entries.map((e) => e.actor))].sort();
  const verify = au.data?.verify;
  return (
    <>
      {verify && (verify.ok
        ? <div className="banner ok">✓ {t('tl.auditOk', { n: au.data.count })}</div>
        : <div className="banner danger" role="alert">✕ {t('tl.auditBad', { msg: visible(verify.message) })}</div>)}
      {au.error && <div className="banner danger" role="alert">{visible(au.error)}</div>}
      <label className="sr-only" htmlFor="actor-filter">{t('tl.actor')}</label>
      <select id="actor-filter" className="input" value={actor} onChange={(e) => setActor(e.target.value)}>
        <option value="">{t('tl.allActors')}</option>
        {actors.map((a) => <option key={a} value={a}>{a}</option>)}
      </select>
      <table className="data-table">
        <thead><tr><th scope="col">#</th><th scope="col">{t('tl.time')}</th><th scope="col">{t('tl.actor')}</th><th scope="col">{t('tl.action')}</th><th scope="col">{t('tl.result')}</th></tr></thead>
        <tbody>
          {entries.filter((e) => !actor || e.actor === actor).map((e) => (
            <tr key={e.seq}><td className="mono small">{e.seq}</td><td className="small nowrap">{formatTs(e.ts, utc)}</td>
              <td><ActorBadge actor={e.actor} before={e.seq < came} /></td><td className="mono small">{visible(e.action)}</td><td className="small">{visible(e.result)}</td></tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

export function ReportsPage({ caseName, hasPlaces, utc, imported }) {
  const { t, lang } = useT();
  const [fmt, setFmt] = useState('html');
  const [st, setSt] = useState({ state: 'idle' });
  const [n, setN] = useState(0);
  const prev = useLoad(`/api/cases/${encodeURIComponent(caseName)}/reports`, [n]);
  const run = async () => {
    setSt({ state: 'busy' });
    try {
      const r = await api.post(`/api/cases/${encodeURIComponent(caseName)}/report?lang=${lang}`, { format: fmt });
      setSt({ state: 'ok', r });
      setN((x) => x + 1);
    } catch (e) {
      setSt({ state: 'error', msg: e.message });
    }
  };
  return (
    <div className="page page-narrow">
      <h1>{t('rep.title')}</h1>
      <ImportedNote imported={imported} utc={utc} />
      <h2 className="first">{t('rep.one')}</h2>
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
      {prev.data?.length > 0 && <details className="previous"><summary>{t('rep.previous')} ({prev.data.length})</summary><ul className="plain">
        {(prev.data || []).slice().reverse().map((r) => (
          <li key={r.name} className="row"><span className="mono">{visible(r.name)}</span>
            <span className="muted small">{formatSize(r.size)} · {formatTs(r.mtime, utc)}</span>
            <DownloadLink href={`/api/cases/${encodeURIComponent(caseName)}/reports/${encodeURIComponent(r.name)}`}>{t('ev.save')}</DownloadLink></li>
        ))}
      </ul></details>}
      <ExportSection caseName={caseName} hasPlaces={hasPlaces} />
    </div>
  );
}
