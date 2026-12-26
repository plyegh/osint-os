import { useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../lib/api.js';
import { problem } from '../lib/errors.js';
import { useT } from '../lib/i18n.js';
import { moduleDescription, moduleTitle } from '../lib/modules.js';
import { externalUrl, middle, visible } from '../lib/safe.js';
import '../lib/strings-pages.js';
import { GROUPS, KINDS, ownTools } from '../lib/tools.js';
import { LEVEL_ORDER, typeLabel } from '../lib/visual.js';
import { Dialog, EntityIcon, LevelBadge } from './common.jsx';
import { NewItemFields, saveNewItem, typable, useNewItem } from './NewItem.jsx';

const PAGE = 60;
const FEW = 6;
const NO_TYPES = [];

/** The catalog, page by page; `more` loads the next one. A newer question drops the answers to the older one. */
function useCatalog(q, group, free, noSignup, kind) {
  const [st, setSt] = useState({ items: [], total: 0, groups: {}, types: [], ignored: [], none: null, for: '', state: 'loading' });
  const [n, setN] = useState(0);
  const ctl = useRef(null);
  const ask = async (offset, signal) => {
    const p = new URLSearchParams({ offset, limit: PAGE });
    if (q.trim()) p.set('q', q.trim());
    if (group) p.set('group', group);
    if (free) p.set('free', 'true');
    if (noSignup) p.set('no_signup', 'true');
    if (kind) p.set('kind', kind);
    return api.get(`/api/catalog?${p}`, { signal });
  };
  const load = async (offset, c) => {
    setSt((s) => ({ ...s, state: 'loading' }));
    try {
      const r = await ask(offset, c.signal);
      setSt((s) => ({ items: offset ? [...s.items, ...r.items] : r.items, total: r.total, groups: r.groups || {}, types: r.types || [], ignored: r.ignored || [],
        none: r.none, for: q, state: 'ok' }));
    } catch (e) {
      if (e.name !== 'AbortError') setSt((s) => ({ ...s, state: 'error' }));
    }
  };
  useEffect(() => {
    const c = new AbortController();
    ctl.current = c;
    const id = setTimeout(() => load(0, c), q ? 250 : 0);
    return () => { clearTimeout(id); c.abort(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q, group, free, noSignup, kind, n]);
  return { ...st, more: () => load(st.items.length, ctl.current), retry: () => setN((x) => x + 1) };
}

/** Contract G2: our own checks first, then links to other people's tools. */
export function ToolsPage({ group: asked, onGroup, word, onWord, modules, modulesError, ceiling, caseName, caseTitle, onRun, onPickFile, busy,
  onOpenExternal, onNewCase, onAdded, toast }) {
  const { t, lang } = useT();
  const group = GROUPS.includes(asked) ? asked : '';
  const [free, setFree] = useState(false);
  const [noSignup, setNoSignup] = useState(false);
  const [kind, setKind] = useState('');
  const [all, setAll] = useState(false);
  const [found, setFound] = useState(null);              // the tool that something was found with
  const cat = useCatalog(word, group, free, noSignup, kind);
  const types = cat.for === word ? cat.types : NO_TYPES;           // an answer to an older question says nothing about this one
  const own = useMemo(() => ownTools(modules, group, word, lang, types), [modules, group, word, lang, types]);
  const why = cat.for === word && ['policy', 'no_tool'].includes(cat.none) ? cat.none : '';
  const shown = all ? own : own.slice(0, FEW);
  const wanted = useRef(null);
  // the case that adding needed is there now
  useEffect(() => { if (caseName && wanted.current) { setFound(wanted.current); wanted.current = null; } }, [caseName]);
  const add = (tool) => { if (caseName) setFound(tool); else { wanted.current = tool; onNewCase(); } };
  const chip = (id, label, n) => (
    <button key={id || 'all'} type="button" className={`filter-chip ${group === id ? 'on' : ''}`} aria-pressed={group === id}
      onClick={() => { onGroup(id); setAll(false); }}>{label}{n !== undefined && <span className="chip-n"> {n}</span>}</button>
  );
  return (
    <div className="page page-narrow tools">
      <h1>{t('tools.title')}</h1>
      <label className="sr-only" htmlFor="tools-q">{t('tools.search')}</label>
      <input id="tools-q" type="search" className="input search" value={word} maxLength={200} placeholder={t('tools.searchHint')} onChange={(e) => onWord(e.target.value)} />
      <div className="filter-chips" role="group" aria-label={t('tools.groups')}>
        {chip('', t('tools.all'))}{GROUPS.map((g) => chip(g, t(`group.${g}`), cat.groups[g]))}
      </div>

      <section aria-labelledby="own-h">
        <h2 id="own-h" className="first">{t('tools.own')}</h2>
        <p className="muted small">{t('tools.ownHint')}</p>
        {modulesError && <p className="inline-error">{t('sugg.modulesError')}</p>}
        {why === 'policy' && <p className="banner warn">{t('tools.none.policy')}</p>}
        {!modulesError && modules.length > 0 && !own.length && why !== 'policy' && <p className="muted">{t('tools.nothingOwn')}</p>}
        <ul className="tool-list">{shown.map((m) => <OwnTool key={m.name} m={m} above={LEVEL_ORDER[m.level] > LEVEL_ORDER[ceiling]} onRun={onRun} onPickFile={onPickFile} busy={busy} />)}</ul>
        {own.length > FEW && <button type="button" className="btn ghost small" aria-expanded={all} onClick={() => setAll((x) => !x)}>
          {all ? t('tools.lessOwn') : t('tools.moreOwn', { n: own.length })}</button>}
      </section>

      <section aria-labelledby="ext-h">
        <div className="tools-ext-head"><h2 id="ext-h">{t('tools.external')}</h2>
          <span className="muted small" role="status">{cat.state === 'error' ? '' : t('tools.count', { n: cat.total })}</span></div>
        <p className="muted small">{t('tools.externalHint')}</p>
        <div className="tools-filters">
          <label className="check"><input type="checkbox" checked={free} onChange={(e) => setFree(e.target.checked)} /> {t('tools.free')}</label>
          <label className="check"><input type="checkbox" checked={noSignup} onChange={(e) => setNoSignup(e.target.checked)} /> {t('tools.noSignup')}</label>
          <label className="sr-only" htmlFor="tools-kind">{t('tools.kind')}</label>
          <select id="tools-kind" className="input small" value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="">{t('tools.kind.all')}</option>
            {KINDS.map((k) => <option key={k} value={k}>{t(`tools.kind.${k}`)}</option>)}
          </select>
        </div>
        {cat.state === 'error' && <p className="error-state" role="alert">{t('tools.failed')} <button type="button" className="btn secondary small" onClick={cat.retry}>{t('common.retry')}</button></p>}
        {cat.state === 'ok' && cat.ignored.length > 0 && <p className="muted small">{t('tools.ignored', { words: middle(cat.ignored.join(', '), 80) })}</p>}
        {cat.state === 'ok' && !cat.items.length && why !== 'policy' && <p className="muted">{t(why === 'no_tool' ? 'tools.none.no_tool' : 'tools.nothing')}</p>}
        {cat.state === 'loading' && !cat.items.length && <div className="skeleton block" />}
        <ul className="tool-list" aria-busy={cat.state === 'loading'}>
          {cat.items.map((c) => <ExternalTool key={c.id} c={c} onOpen={() => onOpenExternal(c.url)} onAdd={() => add(c)} />)}
        </ul>
        {cat.items.length > 0 && cat.items.length < cat.total && <button type="button" className="btn secondary" disabled={cat.state === 'loading'} onClick={cat.more}>{t('tools.more')}</button>}
      </section>
      {found && caseName && <FoundDialog tool={found} caseName={caseName} caseTitle={caseTitle || caseName} onClose={() => setFound(null)}
        onSaved={(value) => { setFound(null); toast(t('found.done', { value: middle(value, 60) }), 'ok'); onAdded(); }} />}
    </div>
  );
}

function OwnTool({ m, above, onRun, onPickFile, busy }) {
  const { t, lang } = useT();
  const title = visible(moduleTitle(m.name, lang, [m]));
  const types = m.input_types || [];
  const typed = typable(types);
  return (
    <li className="tool-row">
      <EntityIcon type={types[0]} size={20} />
      <div className="tool-text"><strong>{title}</strong> <LevelBadge level={m.level} />
        <p className="small">{visible(moduleDescription(m, lang))}</p>
        <p className="muted small">{t('tools.takes', { types: types.map((x) => typeLabel(x, lang)).join(', ') })}
          {above && m.available && <span className="warn-text"> · {t('sugg.above')}</span>}</p></div>
      {!m.available ? <span className="warn-chip" title={visible(m.reason)}>{t('tools.missing')}</span>
        : typed.length ? <button type="button" className="btn secondary small" aria-label={`${t('tools.run')}: ${title}`} onClick={() => onRun(typed, [m.name])}>{t('tools.run')}</button>
          : <button type="button" className="btn secondary small" disabled={busy} aria-label={`${t('tools.addFile')} ${title}`} onClick={onPickFile}>{t('tools.addFile')}</button>}
    </li>
  );
}

/** Everything here was written by other people: only ever text. */
function ExternalTool({ c, onOpen, onAdd }) {
  const { t } = useT();
  const name = visible(c.name);
  const flags = c.flags || [];
  const link = externalUrl(c.url);
  return (
    <li className="tool-row">
      <div className="tool-text"><strong>{name}</strong> <span className="muted small">{link.ok ? visible(link.host) : ''}</span>
        {KINDS.includes(c.kind) && c.kind !== 'web' && <span className="int-badge">{t(`tools.kind.${c.kind}`)}</span>}
        {c.integration && !c.integration.planned && <span className="gem-badge">{t('sugg.integrated')}</span>}
        {flags.includes('paid') && <span className="warn-chip">{t('tools.paid')}</span>}
        {flags.includes('registration') && <span className="warn-chip">{t('tools.signup')}</span>}
        <p className="small" lang="en">{middle(c.description, 260)}</p></div>
      <div className="tool-actions">
        <button type="button" className="btn secondary small" disabled={!link.ok} aria-label={t('tools.openName', { name })} onClick={onOpen}>{t('tools.open')}</button>
        <button type="button" className="btn ghost small" aria-label={t('tools.addName', { name })} onClick={onAdd}>{t('tools.add')}</button>
      </div>
    </li>
  );
}

/** One thing that was found outside, with the page it is from. The engine checks the value as for a run. */
export function FoundDialog({ tool, caseName, caseTitle, onClose, onSaved }) {
  const { t } = useT();
  const item = useNewItem();
  const [url, setUrl] = useState('');
  const [note, setNote] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const badUrl = !!url.trim() && !externalUrl(url).ok;
  useEffect(() => setErr(''), [item.value, item.type, url]);
  const save = async (e) => {
    e.preventDefault();
    if (busy || !item.ready || badUrl) return;
    setBusy(true);
    setErr('');
    try {
      await saveNewItem(caseName, item, { note, url }, t);
      onSaved(item.text);
    } catch (x) {
      setErr(problem(x, t));
      setBusy(false);
    }
  };
  return (
    <Dialog title={t('found.title')} onClose={onClose}
      footer={<><button type="button" className="btn secondary" onClick={onClose}>{t('common.cancel')}</button>
        <button type="submit" form="found" className="btn primary" disabled={busy || !item.ready || badUrl}>{t('found.save')}</button></>}>
      <form id="found" className="form" onSubmit={save}>
        <p className="muted small">{visible(tool.name)} · {t('found.hint', { title: middle(caseTitle, 50) })}</p>
        <NewItemFields item={item} id="fd" label={t('found.value')} autoFocus />
        <label htmlFor="fd-url">{t('found.source')}</label>
        <input id="fd-url" className="input" autoComplete="off" spellCheck={false} maxLength={2000} value={url} placeholder="https://" aria-invalid={badUrl || undefined}
          aria-describedby="fd-url-hint" onChange={(e) => setUrl(e.target.value)} />
        <p id="fd-url-hint" className={`small ${badUrl ? 'inline-error' : 'muted'}`}>{t(badUrl ? 'found.sourceBad' : 'found.sourceHint')}</p>
        <label htmlFor="fd-note">{t('found.note')}</label>
        <textarea id="fd-note" className="input" rows={2} maxLength={10000} value={note} onChange={(e) => setNote(e.target.value)} />
        {err && <p className="inline-error" role="alert">{err}</p>}
      </form>
    </Dialog>
  );
}
