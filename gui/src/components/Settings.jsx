import { useEffect, useState } from 'react';
import { api } from '../lib/api.js';
import { LISTS_COMMAND } from '../lib/findings.js';
import { draftKey, useDraftOf } from '../lib/drafts.js';
import { problem } from '../lib/errors.js';
import { LANGS, useT } from '../lib/i18n.js';
import { formatTs, MAX_TITLE, visible } from '../lib/safe.js';
import { LEVELS } from '../lib/visual.js';
import { usualZone, zones } from '../lib/zones.js';
import { AboutSection } from './About.jsx';
import { ScopeEditor } from './Cases.jsx';
import { SourceCheck } from './SourceCheck.jsx';
import { AutoCheck } from './Watch.jsx';
import { ConfirmDialog, CommandLine, LevelBadge, StateIcon, Switch } from './common.jsx';

const SECTIONS = ['security', 'network', 'ai', 'sources', 'watch', 'case', 'appearance', 'about'];

export function SettingsPage({ section, setSection, system, net = system?.net, systemError, refreshSystem, caseInfo, onCaseSaved, prefs,
  setPrefs, ceiling, setCeiling, running, version, tz, onOpenExternal, onKeys, onDelete }) {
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
        {cur === 'security' && <SecuritySection system={system} error={systemError} refresh={refreshSystem} tz={tz} />}
        {cur === 'network' && <NetworkSection net={net} refresh={refreshSystem} running={running} />}
        {cur === 'ai' && <ProvidersSection />}
        {cur === 'sources' && <><SourceCheck tz={tz} /><SanctionsLists /><h3>{t('src.keys')}</h3><SourcesSection /></>}
        {cur === 'watch' && <AutoCheck />}
        {cur === 'case' && <CaseSection info={caseInfo} onSaved={onCaseSaved} ceiling={ceiling} setCeiling={setCeiling} onDelete={onDelete} />}
        {cur === 'appearance' && (
          <div className="form">
            <label htmlFor="lang">{t('set.language')}</label>
            <select id="lang" className="input" value={prefs.lang} onChange={(e) => setPrefs({ lang: e.target.value })}>
              {LANGS.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
            </select>
            <label htmlFor="tz">{t('set.tz')}</label>
            <select id="tz" className="input" value={prefs.tz || ''} aria-describedby="tz-hint" onChange={(e) => setPrefs({ tz: e.target.value || null })}>
              <option value="">{t('set.tz.auto', { zone: usualZone(prefs.lang) })}</option>
              {zones(prefs.tz).map((z) => <option key={z} value={z}>{z}</option>)}
            </select>
            <p id="tz-hint" className="muted small">{t('set.tz.hint')}</p>
            <label htmlFor="theme">{t('set.theme')}</label>
            <select id="theme" className="input" value={prefs.theme} onChange={(e) => setPrefs({ theme: e.target.value })}>
              {['dark', 'light'].map((v) => <option key={v} value={v}>{t(`set.theme.${v}`)}</option>)}
            </select>
            <Switch checked={prefs.reduceMotion} onChange={(v) => setPrefs({ reduceMotion: v })} label={t('set.reduceMotion')} />
          </div>
        )}
        {cur === 'about' && <AboutSection version={version} onOpenExternal={onOpenExternal} onKeys={onKeys} />}
      </section>
    </div>
  );
}

/** Plain title of a self-test check; the technical id stays visible next to it. */
function checkTitle(id, t) {
  const cpu = /^cpu\.vuln\.(.+)$/.exec(id);
  if (cpu) return t('chk.cpu.vuln', { name: visible(cpu[1]) });
  const key = `chk.${id}`;
  return t(key) === key ? '' : t(key);
}

function CheckRow({ c }) {
  const { t } = useT();
  const title = checkTitle(c.id, t);
  return (
    <li className="status-row">
      <StateIcon state={c.state} />
      <span className={title ? '' : 'mono small'}>{title || visible(c.id)}<span className="sr-only"> · {t(`sec.${c.state}`)}</span></span>
      <span className="muted small">{title && <span className="mono">{visible(c.id)} · </span>}{visible(c.detail)}</span>
    </li>
  );
}

/** Only WARN and FAIL ask for something (contract C6); the rest is there to be read. */
export function SecuritySection({ system, error, refresh, tz }) {
  const { t } = useT();
  const [busy, setBusy] = useState(false);
  const doc = system?.doctor;
  const by = (...states) => (doc?.checks || []).filter((c) => states.includes(c.state));
  const todo = [...by('problem'), ...by('attention'), ...by('unknown')];
  const recheck = async () => { setBusy(true); try { await refresh(true); } finally { setBusy(false); } };
  const group = (label, rows, open = false) => rows.length > 0 && (
    <details open={open}><summary>{label}</summary><ul className="status-rows">{rows.map((c, i) => <CheckRow key={`${c.id}-${i}`} c={c} />)}</ul></details>
  );
  return (
    <div className="security">
      <div className="row">
        {doc && <span className="muted">{t('set.lastCheck', { time: formatTs(doc.checked_at, tz) })}
          {doc.root_checked_at && <> · {t('set.rootCheck', { time: formatTs(doc.root_checked_at, tz) })}</>}</span>}
        <button type="button" className="btn secondary small" onClick={recheck} disabled={busy}>{t('set.recheck')}</button>
      </div>
      {error && <p className="inline-error" role="alert">{t('set.doctorError')}</p>}
      {!doc && !error && <div className="skeleton block" />}
      {doc && <p className={`summary state-${doc.overall}`}><StateIcon state={doc.overall} /> {todo.length ? t('set.summary.bad', { n: todo.length })
        : doc.overall === 'ok' ? t('set.summary.ok') : t('set.summary.unknown')}</p>}
      {todo.length > 0 && <><h3>{t('set.todo')}</h3><ul className="status-rows">{todo.map((c, i) => <CheckRow key={`${c.id}-${i}`} c={c} />)}</ul></>}
      {group(t('set.machine'), by('info'), true)}
      {group(t('set.unchecked', { n: by('skip').length }), by('skip'))}
      {group(t('set.passed', { n: by('ok').length }), by('ok'))}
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
      setErr(problem(e, t));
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
      {want && <ConfirmDialog title={t('net.label')} message={<>{t('set.netConfirm', { mode: t(`net.${want}.short`) })}<br />{t(`net.${want}`)}</>}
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
    api.get('/api/ai/providers').then(setList).catch((e) => setErr(e.status === 503 ? t('set.aiUnavailable') : problem(e, t)));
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
    catch (e) { setMsg(problem(e, t)); }
  };
  const saveKey = async (e) => {
    e.preventDefault();
    const k = key;
    setKey('');                       // never keep the key in UI state longer than needed
    setKeyOpen(false);
    try { await api.post(`/api/ai/keys/${encodeURIComponent(p.id)}`, { key: k }); setMsg(t('set.saved')); onChange(); }
    catch (x) { setMsg(problem(x, t)); }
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
              <label className="sr-only" htmlFor={`key-${p.id}`}>{t('set.apiKey')}</label>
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

/** The lists are only downloaded on request (contract D3), and Studio has no call for it. */
function SanctionsLists() {
  const { t } = useT();
  return (
    <div className="card lists-card">
      <h3>{t('lists.title')}</h3>
      <p>{t('lists.why')}</p>
      <p>{t('lists.how')}</p>
      <CommandLine command={LISTS_COMMAND} />
    </div>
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
      .catch((e) => { if (live) setErr(e.status === 503 ? t('src.unavailable') : problem(e, t)); });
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
  const known = `srckey.${k.name}`;       // our words; a key we do not know keeps those of the engine
  const state = k.set === true ? 'set' : k.set === false ? 'unset' : 'unknown';
  const url = `/api/sources/keys/${encodeURIComponent(k.name)}`;
  const run = async (fn, ok) => {
    setBusy(true);
    setMsg(null);
    try { await fn(); setMsg({ ok: true, text: ok }); onChange(); }
    catch (x) { setMsg({ ok: false, text: problem(x, t) }); }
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
      <p className="muted small">{t(known) === known ? visible(k.description) : t(known)}</p>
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

export const MAX_OCR_LANGS = 3;
/** Languages of the text recognition for this case (contract M5): only installed ones, one to three. */
export function OcrLanguages({ chosen, onChange }) {
  const { t, lang } = useT();
  const [all, setAll] = useState(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let live = true;
    api.get('/api/ocr/languages').then((l) => { if (live) setAll(Array.isArray(l) ? l : []); }).catch(() => { if (live) setFailed(true); });
    return () => { live = false; };
  }, []);
  const name = (l) => visible((lang === 'ko' && l.name_ko) || l.name || l.id);
  const here = (all || []).filter((l) => l.installed);
  const on = chosen.filter((id) => here.some((l) => l.id === id));
  const gone = all ? chosen.filter((id) => !on.includes(id)) : [];
  const toggle = (id) => onChange(on.includes(id) ? on.filter((x) => x !== id) : [...on, id]);
  return (
    <fieldset id="ocr-langs" className="ocr-langs" aria-describedby="ocr-hint" tabIndex={-1}>
      <legend>{t('ocr.title')}</legend>
      {failed && <p className="inline-error">{t('ocr.failed')}</p>}
      {all && !here.length && <p className="muted">{t('ocr.none')}</p>}
      {here.map((l) => {
        const checked = on.includes(l.id);
        return (
          <label key={l.id} className="check">
            <input type="checkbox" checked={checked} disabled={checked ? on.length === 1 : on.length >= MAX_OCR_LANGS} aria-describedby={checked && on.length === 1 ? 'ocr-last' : undefined} onChange={() => toggle(l.id)} /> {name(l)}
          </label>
        );
      })}
      {on.length === 1 && <p id="ocr-last" className="small">{t('ocr.last', { name: name(here.find((l) => l.id === on[0])) })}</p>}
      <p id="ocr-hint" className="muted small">{t('ocr.hint', { n: MAX_OCR_LANGS })}</p>
      {gone.length > 0 && <p className="warn-text small">{t('ocr.gone', { names: gone.map((id) => name(all.find((l) => l.id === id) || { id })).join(', ') })}</p>}
    </fieldset>
  );
}

const NOT_TOUCHED = {};
function CaseSection({ info, onSaved, ceiling, setCeiling, onDelete }) {
  const { t } = useT();
  const kept = draftKey('settings', info?.name || '');
  const [mine, setMine, saved] = useDraftOf(kept, NOT_TOUCHED);      // only what was changed: a case that is loaded again does not undo it
  const [msg, setMsg] = useState(null);
  useEffect(() => { setMsg(null); }, [info?.name]);
  if (!info) return <p className="muted">{t('set.noCase')}</p>;
  const now = { title: info.title || '', description: info.description || '', scope: info.scope || [], allow_external_llm: !!info.allow_external_llm, ai_web: !!info.ai_web, ai_images: !!info.ai_images, ocr_langs: info.ocr_langs || [] };
  const { title, description: desc, scope, allow_external_llm: ext, ai_web: web, ai_images: images, ocr_langs: langs } = { ...now, ...mine };
  const set = (k) => (v) => {
    const next = { ...mine, [k]: v };
    for (const x of Object.keys(next)) if (JSON.stringify(next[x]) === JSON.stringify(now[x])) delete next[x];
    setMsg(null);
    setMine(Object.keys(next).length ? next : null);
  };
  const byAi = !!info.description_by && desc === now.description;
  const [setTitle, setDesc, setScope, setExt, setWeb, setImages, setLangs] = ['title', 'description', 'scope', 'allow_external_llm', 'ai_web', 'ai_images', 'ocr_langs'].map(set);
  const dirty = Object.keys(mine).length > 0;
  const save = async (e) => {
    e.preventDefault();
    const { title: name, ...rest } = mine;
    try {
      const r = dirty ? await api.patch(`/api/cases/${encodeURIComponent(info.name)}`, { ...rest, ...(name?.trim() ? { title: name.trim() } : {}) }) : info;
      saved(mine);
      setMsg({ ok: true, text: t('set.saved') });
      if (dirty) onSaved(r);
    } catch (x) { setMsg({ ok: false, text: x.code === 'bad_ocr_langs' ? t('ocr.refused') : `${t('set.saveFailed')} ${problem(x, t)}` }); }
  };
  return (
    <form className="form" onSubmit={save}>
      <label htmlFor="cs-title">{t('set.caseTitle')}</label>
      <input id="cs-title" className="input" value={title} maxLength={MAX_TITLE} onChange={(e) => setTitle(e.target.value)} aria-describedby="cs-folder" />
      <p id="cs-folder" className="muted small">{t('set.caseFolder', { name: info.name })}</p>
      <label htmlFor="cs-desc">{t('nc.desc')}</label>
      <textarea id="cs-desc" className="input" rows={2} value={desc} maxLength={10000} onChange={(e) => setDesc(e.target.value)} aria-describedby={byAi ? 'cs-desc-by' : undefined} />
      {byAi && <p id="cs-desc-by" className="small"><span className="actor-badge actor-ai">{t('ainote.by')}</span></p>}
      <label htmlFor="cs-scope">{t('nc.scope')}</label>
      <ScopeEditor id="cs-scope" scope={scope} setScope={setScope} />
      <Switch checked={ext} onChange={setExt} label={t('nc.ext')} describedBy="cs-ext-hint" />
      <p id="cs-ext-hint" className="muted small">{t('nc.extHint')}</p>
      <Switch checked={web} onChange={setWeb} label={t('case.web')} describedBy="cs-web-hint" />
      <p id="cs-web-hint" className="muted small">{t('case.webHint')}</p>
      <Switch checked={images} onChange={setImages} label={t('case.images')} describedBy="cs-images-hint" />
      <p id="cs-images-hint" className="muted small">{t('case.imagesHint')}</p>
      <OcrLanguages chosen={langs} onChange={setLangs} />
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
      <div className="row">
        <button type="submit" className="btn primary">{t('common.save')}</button>
        {dirty && <button type="button" className="btn ghost" onClick={() => { setMine(null); setMsg(null); }}>{t('set.undo')}</button>}
        {dirty && !msg && <span className="warn-text small" role="status">{t('set.unsaved')}</span>}
      </div>
      {msg && <p className={msg.ok ? 'ok-text' : 'inline-error'} role={msg.ok ? 'status' : 'alert'}>{visible(msg.text)}</p>}
      {onDelete && <section className="danger-zone"><h3>{t('delCase.button')}</h3><p className="muted small">{t('delCase.hint')}</p>
        <button type="button" className="btn secondary small" onClick={onDelete}>{t('delCase.button')}…</button></section>}
    </form>
  );
}
