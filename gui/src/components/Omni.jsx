import { forwardRef, useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../lib/api.js';
import { useT } from '../lib/i18n.js';
import { visible } from '../lib/safe.js';
import { ENTITY_TYPES, LEVEL_ORDER, typeLabel } from '../lib/visual.js';
import { EntityIcon, LevelBadge } from './common.jsx';
import { ActiveAuthorisation, defaultChecked, ModuleList, modulesForType, RunButton, runPlan } from './Modules.jsx';

/** TopBar omni input: detect → TypeChip → SuggestionPanel (modules + catalog) → run. */
export const OmniInput = forwardRef(function OmniInput({ modules, modulesError, reloadModules, ceiling, onRun,
  onOpenExternal }, inputRef) {
  const { t, lang } = useT();
  const [text, setText] = useState('');
  const [det, setDet] = useState({ state: 'idle', cands: [] });
  const [type, setType] = useState(null);
  const [open, setOpen] = useState(false);
  const [catalog, setCatalog] = useState([]);
  const [checked, setChecked] = useState(new Set());
  const [authorised, setAuthorised] = useState(false);
  const [typeMenu, setTypeMenu] = useState(false);
  const wrap = useRef(null);

  useEffect(() => {
    const q = text.trim();
    if (!q) { setDet({ state: 'idle', cands: [] }); setType(null); setCatalog([]); return undefined; }
    setDet((d) => ({ ...d, state: 'detecting' }));
    const ctl = new AbortController();
    const timer = setTimeout(async () => {
      try {
        const cands = await api.get(`/api/detect?q=${encodeURIComponent(q)}`, { signal: ctl.signal });
        setDet({ state: cands.length > 1 ? 'ambiguous' : 'detected', cands });
        setType(cands.length ? cands[0].type : 'keyword');
        const sugg = await api.get(`/api/suggest?limit=8&q=${encodeURIComponent(cands.length ? cands[0].type : q)}`,
          { signal: ctl.signal });
        setCatalog(Array.isArray(sugg) ? sugg : []);
      } catch (e) {
        if (e.name !== 'AbortError') { setDet({ state: 'error', cands: [] }); setType('keyword'); setTypeMenu(true); }
      }
    }, 250);
    return () => { clearTimeout(timer); ctl.abort(); };
  }, [text]);

  const list = useMemo(() => modulesForType(modules, type), [modules, type]);
  useEffect(() => { setChecked(defaultChecked(list.filter((m) => LEVEL_ORDER[m.level] <= LEVEL_ORDER[ceiling]))); setAuthorised(false); }, [list, ceiling]);
  const plan = runPlan(list, checked);

  useEffect(() => {
    const onDoc = (e) => { if (wrap.current && !wrap.current.contains(e.target)) setOpen(false); };
    document.addEventListener('mousedown', onDoc);
    return () => document.removeEventListener('mousedown', onDoc);
  }, []);

  const value = (det.cands.find((c) => c.type === type) || {}).value || text.trim();
  const run = () => {
    if (!plan.n || (plan.level === 'active' && !authorised)) return;
    onRun({ input: value, modules: plan.names, level: plan.level, authorised });
    setOpen(false);
  };
  const onKeyDown = (e) => {
    if (e.key === 'Escape') { setOpen(false); setTypeMenu(false); }
    if (e.key === 'Enter' && e.ctrlKey) { e.preventDefault(); run(); }
    if (e.key === 'ArrowDown') setOpen(true);
  };
  const others = det.cands.filter((c) => c.type !== type).map((c) => typeLabel(c.type, lang));

  return (
    <div className="omni" ref={wrap} onKeyDown={onKeyDown}>
      <div className="omni-field">
        {type && (
          <button type="button" className="type-chip" aria-haspopup="menu" aria-expanded={typeMenu}
            onClick={() => setTypeMenu((v) => !v)} title={others.length ? t('omni.also', { types: others.join(', ') }) : ''}>
            {det.state === 'detecting' ? <span className="spinner" aria-hidden="true" /> : <EntityIcon type={type} size={14} />}
            <span>{typeLabel(type, lang)}</span>{others.length > 0 && <span aria-hidden="true">▾</span>}
          </button>
        )}
        <input ref={inputRef} type="text" value={text} spellCheck={false} autoComplete="off"
          aria-label={t('omni.label')} placeholder={t('omni.placeholder')} maxLength={4096}
          onChange={(e) => { setText(e.target.value); setOpen(true); }} onFocus={() => text && setOpen(true)} />
        {text && <button type="button" className="btn ghost icon-btn" aria-label={t('common.close')} onClick={() => { setText(''); setOpen(false); }}>✕</button>}
        <kbd className="omni-kbd" aria-hidden="true">/</kbd>
      </div>
      {typeMenu && (
        <ul className="menu type-menu" role="menu">
          {[...det.cands.map((c) => c.type), ...ENTITY_TYPES.filter((x) => !det.cands.some((c) => c.type === x))].map((ty) => (
            <li key={ty} role="none">
              <button type="button" role="menuitemradio" aria-checked={ty === type} onClick={() => { setType(ty); setTypeMenu(false); }}>
                <EntityIcon type={ty} size={14} /> {typeLabel(ty, lang)}
              </button>
            </li>
          ))}
        </ul>
      )}
      {open && text.trim() && (
        <div className="popover suggestion-panel" role="dialog" aria-label={t('omni.label')}>
          {det.state === 'error' && <p className="inline-error">{t('omni.detectFailed')}</p>}
          {type === 'keyword' && det.state !== 'detecting' && <p className="muted">{t('omni.keyword')}</p>}
          {type && <ModuleList type={type} list={list} ceiling={ceiling} checked={checked} setChecked={setChecked}
            error={modulesError} onRetry={reloadModules} />}
          {catalog.length > 0 && (
            <section className="catalog">
              <h3>{t('sugg.catalog')}</h3>
              <ul>
                {catalog.map((c) => (
                  <li key={c.id} className="catalog-row">
                    <span className="catalog-name">{visible(c.name)}</span>
                    <span className="muted"> · {visible(c.kind)} · {visible(c.category)}</span>
                    {(c.flags || []).includes('hidden-gem') && <span className="gem-badge">◆ {t('sugg.gem')}</span>}
                    {c.integration && <span className="int-badge">{t('sugg.integrated')}</span>}
                    <span className="catalog-desc muted">{visible(String(c.description || '').slice(0, 160))}</span>
                    <button type="button" className="btn ghost" onClick={() => onOpenExternal(c.url)}>{t('common.open')}</button>
                  </li>
                ))}
              </ul>
            </section>
          )}
          <ActiveAuthorisation plan={plan} authorised={authorised} setAuthorised={setAuthorised} />
          <div className="panel-footer">
            <span className="muted">{t('sugg.ceiling', { level: t(`level.${ceiling}.word`) })} <LevelBadge level={ceiling} /></span>
            <RunButton plan={plan} onRun={run} busy={plan.level === 'active' && !authorised} />
          </div>
        </div>
      )}
    </div>
  );
});
