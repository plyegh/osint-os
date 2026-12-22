import { useEffect, useState } from 'react';
import { api } from '../lib/api.js';
import { LANGS, useT } from '../lib/i18n.js';
import { formatTs, visible } from '../lib/safe.js';
import { LEVELS } from '../lib/visual.js';
import { ScopeEditor } from './Cases.jsx';
import { ConfirmDialog, LevelBadge, StateIcon, Switch } from './common.jsx';

const SECTIONS = ['security', 'network', 'ai', 'sources', 'case', 'appearance', 'about'];

export function SettingsPage({ section, setSection, system, systemError, refreshSystem, caseInfo, onCaseSaved, prefs,
  setPrefs, ceiling, setCeiling, running, version, utc }) {
  const { t } = useT();
  const cur = SECTIONS.includes(section) ? section : 'security';
  return (
    <div className="page settings">
      <nav className="settings-nav" aria-label={t('set.title')}>
        <h1>{t('set.title')}</h1>
        <ul>
          {SECTIONS.map((s) => (
            <li key={s}><button type="button" className={`nav-item ${cur === s ? 'active' : ''}`}
              aria-current={cur === s ? 'page' : undefined} onClick={() => setSection(s)}>{t(`set.${s}`)}</button></li>
          ))}
        </ul>
      </nav>
      <section className="settings-body" aria-labelledby="set-h">
        <h2 id="set-h">{t(`set.${cur}`)}</h2>
        {cur === 'security' && <SecuritySection system={system} error={systemError} refresh={refreshSystem} utc={utc} />}
        {cur === 'network' && <NetworkSection net={system?.net} refresh={refreshSystem} running={running} />}
        {cur === 'ai' && <ProvidersSection />}
        {cur === 'sources' && <SourcesSection />}
        {cur === 'case' && <CaseSection info={caseInfo} onSaved={onCaseSaved} ceiling={ceiling} setCeiling={setCeiling} />}
        {cur === 'appearance' && (
          <div className="form">
            <label htmlFor="lang">{t('set.language')}</label>
            <select id="lang" className="input" value={prefs.lang} onChange={(e) => setPrefs({ lang: e.target.value })}>
              {LANGS.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
            </select>
            <Switch checked={prefs.reduceMotion} onChange={(v) => setPrefs({ reduceMotion: v })} label={t('set.reduceMotion')} />
          </div>
        )}
        {cur === 'about' && <p>OSINT Studio · {t('set.version', { v: version || '?' })}</p>}
      </section>
    </div>
  );
}

function SecuritySection({ system, error, refresh, utc }) {
  const { t } = useT();
  const [busy, setBusy] = useState(false);
  const doc = system?.doctor;
  const bad = (doc?.checks || []).filter((c) => c.state !== 'ok').length;
  const recheck = async () => { setBusy(true); try { await refresh(true); } finally { setBusy(false); } };
  return (
    <div>
      <div className="row">
        {doc && <span className="muted">{t('set.lastCheck', { time: formatTs(doc.checked_at, utc) })}</span>}
        <button type="button" className="btn secondary small" onClick={recheck} disabled={busy}>{t('set.recheck')}</button>
      </div>
      {error && <p className="inline-error">{t('set.doctorError')}</p>}
      {doc && <p className={`summary state-${doc.overall}`}><StateIcon state={doc.overall} /> {bad ? t('set.summary.bad', { n: bad }) : t('set.summary.ok')}</p>}
      <ul className="status-rows">
        {(doc?.checks || []).map((c) => (
          <li key={c.id} className="status-row">
            <StateIcon state={c.state} />
            <span className="mono">{visible(c.id)}</span>
            <span className={`state-word state-${c.state}`}>{t(`sec.${c.state}`)}</span>
            <span className="muted">{visible(c.detail)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function NetworkSection({ net, refresh, running }) {
  const { t } = useT();
  const [want, setWant] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const mode = net?.mode || 'unknown';
  const apply = async () => {
    const m = want;
    setWant(null);
    setBusy(true);
    setErr(null);
    try {
      await api.post('/api/system/net', { mode: m, confirm: true });
      await refresh(true);
    } catch (e) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div>
      <p>{t(`net.${mode}`)}</p>
      <div className="segmented" role="radiogroup" aria-label={t('net.label')}>
        {['direct', 'tor', 'tor-strict'].map((m) => (
          <button key={m} type="button" role="radio" aria-checked={mode === m} className={mode === m ? 'on' : ''}
            disabled={busy || !net?.available || mode === m} onClick={() => setWant(m)}>{t(`net.${m}.short`)}</button>
        ))}
      </div>
      <ul className="plain small muted">{['direct', 'tor', 'tor-strict'].map((m) => <li key={m}>{t(`net.${m}`)}</li>)}</ul>
      <p className="muted small">{t('set.netExplain')}</p>
      {running && <p className="warn-text">{t('set.netRuns')}</p>}
      {busy && <p role="status">{t('set.netBusy')}</p>}
      {err && <p className="inline-error" role="alert">{visible(err)}</p>}
      {want && <ConfirmDialog title={t('net.label')} message={t('set.netConfirm', { mode: t(`net.${want}.short`) })}
        confirmLabel={t(`net.${want}.short`)} onConfirm={apply} onCancel={() => setWant(null)} />}
    </div>
  );
}

function ProvidersSection() {
  const { t } = useT();
  const [list, setList] = useState(null);
  const [err, setErr] = useState(null);
  const [n, setN] = useState(0);
  useEffect(() => {
    api.get('/api/ai/providers').then(setList).catch((e) => setErr(e.status === 503 ? t('set.aiUnavailable') : e.message));
  }, [n, t]);
  if (err) return <p className="inline-error">{visible(err)}</p>;
  if (!list) return <p className="muted">{t('common.loading')}</p>;
  return (
    <ul className="provider-cards">
      {list.map((p) => <ProviderCard key={p.id} p={p} onChange={() => setN((x) => x + 1)} />)}
    </ul>
  );
}

function ProviderCard({ p, onChange }) {
  const { t } = useT();
  const [model, setModel] = useState(p.model || '');
  const [keyOpen, setKeyOpen] = useState(false);
  const [key, setKey] = useState('');
  const [msg, setMsg] = useState(null);
  const save = async (patch) => {
    try { await api.put(`/api/ai/providers/${encodeURIComponent(p.id)}`, patch); setMsg(t('set.saved')); onChange(); }
    catch (e) { setMsg(e.message); }
  };
  const saveKey = async (e) => {
    e.preventDefault();
    const k = key;
    setKey('');                       // never keep the key in UI state longer than needed
    setKeyOpen(false);
    try { await api.post(`/api/ai/keys/${encodeURIComponent(p.id)}`, { key: k }); setMsg(t('set.saved')); onChange(); }
    catch (x) { setMsg(x.message); }
  };
  return (
    <li className="card provider-card">
      <div className="row"><strong>{visible(p.name)}</strong><span className="muted">{p.local ? t('set.local') : t('set.external')}</span></div>
      <Switch checked={p.enabled} onChange={(v) => save({ enabled: v })} label={t('set.enabled')} />
      <label htmlFor={`model-${p.id}`}>{t('set.model')}</label>
      <div className="row">
        <input id={`model-${p.id}`} className="input mono" value={model} maxLength={200} onChange={(e) => setModel(e.target.value)} />
        <button type="button" className="btn secondary small" onClick={() => save({ model })}>{t('common.save')}</button>
      </div>
      {!p.local && (
        <>
          <p className="muted">{p.configured ? t('set.keyStored') : t('set.noKey')}</p>
          {keyOpen ? (
            <form onSubmit={saveKey} className="row">
              <label className="sr-only" htmlFor={`key-${p.id}`}>API key</label>
              <input id={`key-${p.id}`} className="input mono" type="password" autoComplete="off" spellCheck={false}
                value={key} maxLength={4096} onChange={(e) => setKey(e.target.value)} data-autofocus />
              <button type="submit" className="btn primary small" disabled={!key}>{t('set.saveKey')}</button>
              <button type="button" className="btn ghost small" onClick={() => { setKey(''); setKeyOpen(false); }}>{t('common.cancel')}</button>
            </form>
          ) : (
            <div className="row">
              <button type="button" className="btn secondary small" onClick={() => setKeyOpen(true)}>{p.configured ? t('set.replaceKey') : t('set.setKey')}</button>
              {p.configured && <button type="button" className="btn ghost small" onClick={async () => { await api.del(`/api/ai/keys/${encodeURIComponent(p.id)}`); onChange(); }}>{t('set.removeKey')}</button>}
            </div>
          )}
          <p className="muted small">{t('set.keyNever')}</p>
        </>
      )}
      {msg && <p className="small" role="status">{visible(msg)}</p>}
    </li>
  );
}

// Collection-source API keys (GitHub, urlscan, OTX, ...). Write-only: the backend only ever
// reports set / unset / unknown; the value lives in this component just until it is sent.
export function SourcesSection() {
  const { t } = useT();
  const [list, setList] = useState(null);
  const [err, setErr] = useState(null);
  const [n, setN] = useState(0);
  useEffect(() => {
    let live = true;
    api.get('/api/sources/keys')
      .then((l) => { if (live) { setList(Array.isArray(l) ? l : []); setErr(null); } })
      .catch((e) => { if (live) setErr(e.status === 503 ? t('src.unavailable') : e.message); });
    return () => { live = false; };
  }, [n, t]);
  if (err) return <p className="inline-error" role="alert">{visible(err)}</p>;
  if (!list) return <p className="muted">{t('common.loading')}</p>;
  return (
    <div>
      <p className="muted">{t('src.intro')}</p>
      {list.length === 0 && <p className="muted">{t('src.none')}</p>}
      <ul className="source-keys">
        {list.map((k) => <SourceKeyRow key={k.name} k={k} onChange={() => setN((x) => x + 1)} />)}
      </ul>
      <p className="muted small">{t('set.keyNever')}</p>
    </div>
  );
}

function SourceKeyRow({ k, onChange }) {
  const { t } = useT();
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const id = `srckey-${k.name}`;
  const state = k.set === true ? 'set' : k.set === false ? 'unset' : 'unknown';
  const url = `/api/sources/keys/${encodeURIComponent(k.name)}`;
  const run = async (fn, ok) => {
    setBusy(true);
    setMsg(null);
    try { await fn(); setMsg({ ok: true, text: ok }); onChange(); }
    catch (x) { setMsg({ ok: false, text: x.message }); }
    finally { setBusy(false); }
  };
  const save = (e) => {
    e.preventDefault();
    const v = value;
    setValue('');                     // never keep the key in UI state longer than needed
    if (v) run(() => api.put(url, { value: v }), t('set.saved'));
  };
  return (
    <li className="card source-key" data-source={k.name}>
      <div className="row">
        <strong className="mono">{visible(k.name)}</strong>
        <span className={`key-badge key-${state}`}>{t(`src.${state}`)}</span>
      </div>
      <p className="muted small">{visible(k.description)}</p>
      <form onSubmit={save} className="row">
        <label className="sr-only" htmlFor={id}>{t('src.label', { name: k.name })}</label>
        <input id={id} className="input mono" type="password" autoComplete="off" spellCheck={false}
          placeholder={state === 'set' ? t('src.replace') : t('src.enter')}
          value={value} maxLength={4096} onChange={(e) => setValue(e.target.value)} disabled={busy} />
        <button type="submit" className="btn primary small" disabled={busy || !value}>{t('common.save')}</button>
        {state !== 'unset' && (
          <button type="button" className="btn ghost small" disabled={busy}
            onClick={() => run(() => api.del(url), t('src.removed'))}>{t('set.removeKey')}</button>
        )}
      </form>
      {msg && <p className={`small ${msg.ok ? '' : 'inline-error'}`} role="status">{visible(msg.text)}</p>}
    </li>
  );
}

function CaseSection({ info, onSaved, ceiling, setCeiling }) {
  const { t } = useT();
  const [desc, setDesc] = useState(info?.description || '');
  const [scope, setScope] = useState(info?.scope || []);
  const [ext, setExt] = useState(!!info?.allow_external_llm);
  const [msg, setMsg] = useState(null);
  useEffect(() => { setDesc(info?.description || ''); setScope(info?.scope || []); setExt(!!info?.allow_external_llm); }, [info]);
  if (!info) return <p className="muted">{t('set.noCase')}</p>;
  const save = async (e) => {
    e.preventDefault();
    try {
      const r = await api.patch(`/api/cases/${encodeURIComponent(info.name)}`, { description: desc, scope, allow_external_llm: ext });
      setMsg(t('set.saved'));
      onSaved(r);
    } catch (x) { setMsg(x.message); }
  };
  return (
    <form className="form" onSubmit={save}>
      <p className="mono">{info.name}</p>
      <label htmlFor="cs-desc">{t('nc.desc')}</label>
      <textarea id="cs-desc" className="input" rows={2} value={desc} maxLength={10000} onChange={(e) => setDesc(e.target.value)} />
      <label htmlFor="cs-scope">{t('nc.scope')}</label>
      <ScopeEditor id="cs-scope" scope={scope} setScope={setScope} />
      <Switch checked={ext} onChange={setExt} label={t('nc.ext')} describedBy="cs-ext-hint" />
      <p id="cs-ext-hint" className="muted small">{t('nc.extHint')}</p>
      <fieldset className="radio-row">
        <legend>{t('set.ceiling')}</legend>
        {LEVELS.map((l) => (
          <label key={l} className="radio">
            <input type="radio" name="ceiling" value={l} checked={ceiling === l} onChange={() => setCeiling(l)}
              disabled={l === 'active' && !(info.scope || []).length} />
            <LevelBadge level={l} />
          </label>
        ))}
        <p className="muted small">{t('set.ceilingHint')}</p>
      </fieldset>
      <button type="submit" className="btn primary">{t('common.save')}</button>
      {msg && <p role="status">{visible(msg)}</p>}
    </form>
  );
}
