import { useRef, useState } from 'react';
import logoRender from '../../../os/overlay/includes.chroot/usr/share/osint-os/branding/logo-render-512.png';
import { importCase } from '../lib/api.js';
import { problem } from '../lib/errors.js';
import { useT } from '../lib/i18n.js';
import { formatDay, formatTs, MAX_TITLE, middle, visible } from '../lib/safe.js';
import { CommandLine, Dialog, EmptyState, Switch } from './common.jsx';

export const caseTitle = (c) => visible(c.title || c.name);

/** The title; imported cases that share it with another one are told apart: "(imported 2)". */
export function caseLabel(c, cases, t) {
  const same = c.imported ? cases.filter((x) => !x.damaged && !x.unavailable && caseTitle(x) === caseTitle(c)) : [];
  if (same.length < 2) return caseTitle(c);
  const twins = same.filter((x) => x.imported).sort((a, b) => a.imported.at - b.imported.at || (a.name < b.name ? -1 : 1));
  return `${caseTitle(c)} (${twins.length > 1 ? t('imported.tagN', { i: twins.findIndex((x) => x.name === c.name) + 1 }) : t('imported.tag')})`;
}

function CaseCard({ c, cases, onOpen, onDelete, onRetry, tz }) {
  const { t } = useT();
  const del = onDelete && <button type="button" className="btn ghost small case-delete" onClick={() => onDelete(c)} aria-label={t('delCase.of', { title: caseTitle(c) })}>{t('delCase.short')}</button>;
  if (c.damaged) {
    return (
      <div className="card case-card damaged" role="group" aria-label={caseTitle(c)}>
        <span className="case-name">{caseTitle(c)}</span>
        <span className="warn-chip">{t('cases.damaged')}</span>
        <span className="muted small">{t('cases.damagedHint')}</span>
        <span className="muted small mono">{c.name}</span>
        {del}
      </div>
    );
  }
  if (c.unavailable) {            // no button to delete it: nothing is known about what is in it
    return (
      <div className="card case-card damaged" role="group" aria-label={caseTitle(c)}>
        <span className="case-name">{caseTitle(c)}</span>
        <span className="warn-chip">{t('cases.unavailable')}</span>
        <span className="muted small">{t('cases.unavailableHint')}</span>
        <span className="muted small mono">{c.name}</span>
        <button type="button" className="btn secondary small" onClick={onRetry}>{t('common.retry')}</button>
      </div>
    );
  }
  const label = caseLabel(c, cases, t);
  return (
    <><button type="button" className="card case-card" onClick={() => onOpen(c.name)} aria-label={t('cases.open', { name: label })}>
      <span className="case-name">{label}</span>
      <span className="case-desc">{visible(c.description) || ' '}</span>
      {c.description && c.description_by && <span className="actor-badge actor-ai">{t('ainote.by')}</span>}
      <span className="muted">{t('cases.entities', { n: c.entities })} · {t('cases.runs', { n: c.runs })}</span>
      {((c.scope || []).length > 0 || c.allow_external_llm) && (
        <span className="muted">{[(c.scope || []).length ? t('cases.scope', { n: c.scope.length }) : '', c.allow_external_llm ? t('cases.ext.on') : ''].filter(Boolean).join(' · ')}</span>
      )}
      {c.pending_approvals > 0 && <span className="warn-text">⚑ {t('cases.pending', { n: c.pending_approvals })}</span>}
      <span className="spacer" />
      {c.imported && <span className="muted small">{t('imported.short', { date: formatDay(c.imported.at, tz) })}</span>}
      <span className="muted small">{t('cases.updated', { time: formatTs(c.updated, tz) })}</span>
    </button>{del}</>
  );
}

// code of core/importer.py or studio/server.py -> our sentence `imp.err.<word>`
const IMPORT_ERRORS = { not_an_archive: 'other_file', empty: 'other_file', damaged: 'damaged', cut_off: 'damaged', too_large: 'unpacked', upload_too_large: 'upload',
  no_space: 'no_space', bad_name: 'altered', bad_member: 'altered', manifest: 'altered', schema: 'altered', hash: 'hash', bad_data: 'bad_data', audit: 'audit',
  newer: 'newer' };

/** Contract E4: a case from another computer, as our own archive. */
function ImportCase({ onImported, st, setSt }) {
  const { t } = useT();
  const input = useRef(null);
  const pick = async (file) => {
    setSt({ busy: file.name });
    try {
      const made = await importCase(file);
      setSt(null);
      onImported(made);
    } catch (e) {
      const code = e.status === 413 ? 'upload_too_large' : e.code || '';
      setSt({ file: file.name, code, word: IMPORT_ERRORS[code] || 'other', msg: problem(e, t) });
    }
  };
  return (
    <>
      <button type="button" className="btn secondary" disabled={!!st?.busy} title={t('imp.hint')} onClick={() => input.current?.click()}>
        {st?.busy && <span className="spinner" aria-hidden="true" />} {t('imp.button')}</button>
      <input ref={input} type="file" accept=".zst" hidden tabIndex={-1} aria-hidden="true" data-testid="import-case"
        onChange={(e) => { const [file] = e.target.files; e.target.value = ''; if (file) pick(file); }} />
    </>
  );
}

function ImportState({ st, onClose }) {
  const { t } = useT();
  if (!st) return null;
  if (st.busy) return <p className="banner info" role="status">{t('imp.busy', { name: middle(st.busy, 60) })}</p>;
  return (
    <div className="banner danger import-error" role="alert">
      <div><strong>{t('imp.failed', { name: middle(st.file, 60) })}</strong>
        <p>{t(`imp.err.${st.word}`)} {t('imp.nothing')}</p>
        {st.word === 'upload' && <CommandLine command="osint case import" />}
        <details className="small"><summary>{t('log.raw')}</summary>{visible(st.msg)}{st.code && <span className="mono"> [{visible(st.code)}]</span>}</details></div>
      <button type="button" className="btn ghost icon-btn" aria-label={t('common.close')} onClick={onClose}>×</button>
    </div>
  );
}

export function CasesPage({ cases, error, loading, onOpen, onNew, onImported, onRetry, onDelete, tz }) {
  const { t } = useT();
  const [q, setQ] = useState('');
  const [imp, setImp] = useState(null);
  const needle = q.trim().toLowerCase();
  const shown = cases.filter((c) => !needle || [c.title, c.name, c.description].join(' ').toLowerCase().includes(needle))
    .sort((a, b) => (b.updated || 0) - (a.updated || 0));
  return (
    <div className="page page-narrow">
      <div className="page-head">
        <h1>{t('cases.title')}</h1>
        <span className="spacer" />
        <ImportCase onImported={onImported} st={imp} setSt={setImp} />
        <button type="button" className="btn primary" onClick={onNew}>+ {t('cases.new')}</button>
      </div>
      <ImportState st={imp} onClose={() => setImp(null)} />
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
          <ul className="card-grid">{shown.map((c) => <li key={c.name}><CaseCard c={c} cases={cases} onOpen={onOpen} onDelete={onDelete} onRetry={onRetry} tz={tz} /></li>)}</ul>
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

/** Only the title is asked; the folder name is generated by the engine (contract C8). */
export function NewCaseDialog({ initialTitle = '', pendingRun, onCreate, onClose }) {
  const { t } = useT();
  const [title, setTitle] = useState(initialTitle);
  const [desc, setDesc] = useState('');
  const [scope, setScope] = useState([]);
  const [ext, setExt] = useState(false);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setErr(null);
    try {
      const body = { description: desc, scope, allow_external_llm: ext };
      if (title.trim()) body.title = title.trim();
      await onCreate(body);
    } catch (x) {
      setErr(problem(x, t));
      setBusy(false);
    }
  };
  return (
    <Dialog title={t('nc.title')} onClose={onClose}
      footer={<>
        <button type="button" className="btn secondary" onClick={onClose}>{t('common.cancel')}</button>
        <button type="submit" form="new-case" className="btn primary" aria-disabled={busy}>
          {pendingRun ? t('nc.createRun') : t('nc.create')}</button>
      </>}>
      <form id="new-case" onSubmit={submit} className="form">
        <label htmlFor="nc-title">{t('nc.name')}</label>
        <input id="nc-title" className="input" value={title} maxLength={MAX_TITLE} data-autofocus autoComplete="off"
          placeholder={t('nc.placeholder')} onFocus={(e) => e.target.select()} onChange={(e) => setTitle(e.target.value)} />
        <details className="advanced">
          <summary>{t('nc.advanced')}</summary>
          <label htmlFor="nc-desc">{t('nc.desc')}</label>
          <textarea id="nc-desc" className="input" rows={2} value={desc} maxLength={10000} onChange={(e) => setDesc(e.target.value)} />
          <label htmlFor="nc-scope">{t('nc.scope')}</label>
          <ScopeEditor id="nc-scope" scope={scope} setScope={setScope} />
          <Switch checked={ext} onChange={setExt} label={t('nc.ext')} describedBy="nc-ext-hint" />
          <p id="nc-ext-hint" className="muted small">{t('nc.extHint')}</p>
        </details>
        {err && <p className="inline-error" role="alert">{visible(err)}</p>}
      </form>
    </Dialog>
  );
}
