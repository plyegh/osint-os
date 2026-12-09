import { useState } from 'react';
import logoRender from '../../../os/overlay/includes.chroot/usr/share/osint-os/branding/logo-render-512.png';
import { useT } from '../lib/i18n.js';
import { CASE_NAME_RE, formatTs, visible } from '../lib/safe.js';
import { Dialog, EmptyState, Switch } from './common.jsx';

export function CasesPage({ cases, error, loading, onOpen, onNew, onRetry, utc }) {
  const { t } = useT();
  const [q, setQ] = useState('');
  const shown = cases.filter((c) => !q || c.name.includes(q.toLowerCase()) ||
    String(c.description || '').toLowerCase().includes(q.toLowerCase()))
    .sort((a, b) => (b.updated || 0) - (a.updated || 0));
  return (
    <div className="page page-narrow">
      <div className="page-head">
        <h1>{t('cases.title')}</h1>
        <button type="button" className="btn primary" onClick={onNew}>+ {t('cases.new')}</button>
      </div>
      {error ? (
        <div className="error-state"><p>{t('cases.error')}: {visible(error)}</p>
          <button type="button" className="btn secondary" onClick={onRetry}>{t('common.retry')}</button></div>
      ) : loading ? (
        <div className="card-grid">{[0, 1, 2].map((i) => <div key={i} className="card skeleton" />)}</div>
      ) : cases.length === 0 ? (
        <EmptyState art={<img src={logoRender} alt="" width="160" height="160" />} title={t('cases.empty')}
          hint={t('cases.tip')} action={<button type="button" className="btn primary" onClick={onNew}>{t('cases.new')}</button>} />
      ) : (
        <>
          <input type="search" className="input search" placeholder={t('cases.search')} aria-label={t('cases.search')}
            value={q} onChange={(e) => setQ(e.target.value)} />
          <ul className="card-grid">
            {shown.map((c) => (
              <li key={c.name}>
                <button type="button" className="card case-card" onClick={() => onOpen(c.name)}
                  aria-label={t('cases.open', { name: c.name })}>
                  <span className="case-name mono">{c.name}</span>
                  <span className="case-desc">{visible(c.description) || ' '}</span>
                  <span className="muted">{t('cases.entities', { n: c.entities })} · {t('cases.runs', { n: c.runs })}</span>
                  <span className="muted">{t('cases.scope', { n: (c.scope || []).length })} · {c.allow_external_llm ? t('cases.ext.on') : t('cases.ext.off')}</span>
                  {c.pending_approvals > 0 && <span className="warn-text">⚑ {t('cases.pending', { n: c.pending_approvals })}</span>}
                  <span className="muted small">{t('cases.updated', { time: formatTs(c.updated, utc) })}</span>
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

export function ScopeEditor({ scope, setScope, id }) {
  const { t } = useT();
  const [draft, setDraft] = useState('');
  const add = (raw) => {
    const parts = raw.split(/[,\s]+/).map((s) => s.trim()).filter(Boolean);
    if (parts.length) setScope([...new Set([...scope, ...parts])].slice(0, 500));
    setDraft('');
  };
  return (
    <div className="scope-editor">
      <ul className="chips">
        {scope.map((s) => (
          <li key={s} className="chip mono">{visible(s)}
            <button type="button" className="chip-x" aria-label={t('common.remove', { item: s })}
              onClick={() => setScope(scope.filter((x) => x !== s))}>×</button></li>
        ))}
      </ul>
      <input id={id} className="input" value={draft} onChange={(e) => setDraft(e.target.value)} maxLength={300}
        onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ',') { e.preventDefault(); add(draft); } }}
        onBlur={() => draft && add(draft)} aria-describedby={`${id}-hint`} />
      <p id={`${id}-hint`} className="muted small">{t('nc.scopeHint')}</p>
    </div>
  );
}

export function NewCaseDialog({ initialName = '', pendingRun, onCreate, onClose }) {
  const { t } = useT();
  const [name, setName] = useState(initialName);
  const [desc, setDesc] = useState('');
  const [scope, setScope] = useState([]);
  const [ext, setExt] = useState(false);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const valid = CASE_NAME_RE.test(name);
  const submit = async (e) => {
    e.preventDefault();
    if (!valid || busy) return;
    setBusy(true);
    setErr(null);
    try {
      await onCreate({ name, description: desc, scope, allow_external_llm: ext });
    } catch (x) {
      setErr(x.message);
      setBusy(false);
    }
  };
  return (
    <Dialog title={t('nc.title')} onClose={onClose}
      footer={<>
        <button type="button" className="btn secondary" onClick={onClose}>{t('common.cancel')}</button>
        <button type="submit" form="new-case" className="btn primary" disabled={!valid || busy}>
          {pendingRun ? t('nc.createRun') : t('nc.create')}</button>
      </>}>
      <form id="new-case" onSubmit={submit} className="form">
        <label htmlFor="nc-name">{t('nc.name')}</label>
        <input id="nc-name" className="input mono" value={name} maxLength={64} data-autofocus
          onChange={(e) => setName(e.target.value)} aria-invalid={!!name && !valid} aria-describedby="nc-name-hint" />
        <p id="nc-name-hint" className={`small ${name && !valid ? 'inline-error' : 'muted'}`}>
          {name && !valid ? t('nc.nameBad') : t('nc.nameHint')}</p>
        <label htmlFor="nc-desc">{t('nc.desc')}</label>
        <textarea id="nc-desc" className="input" rows={2} value={desc} maxLength={10000} onChange={(e) => setDesc(e.target.value)} />
        <label htmlFor="nc-scope">{t('nc.scope')}</label>
        <ScopeEditor id="nc-scope" scope={scope} setScope={setScope} />
        <Switch checked={ext} onChange={setExt} label={t('nc.ext')} describedBy="nc-ext-hint" />
        <p id="nc-ext-hint" className="muted small">{t('nc.extHint')}</p>
        {err && <p className="inline-error" role="alert">{visible(err)}</p>}
      </form>
    </Dialog>
  );
}
