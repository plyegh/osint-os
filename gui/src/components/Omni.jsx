import { forwardRef, useEffect, useImperativeHandle, useMemo, useRef, useState } from 'react';
import { api } from '../lib/api.js';
import { countries, defaultCountry, needsCountry } from '../lib/countries.js';
import { useT } from '../lib/i18n.js';
import { asType, hintKey, hostOf, misfit, prefixType } from '../lib/input.js';
import { moduleTitle } from '../lib/modules.js';
import { localPathType } from '../lib/run.js';
import { visible } from '../lib/safe.js';
import { ENTITY_TYPES, LEVEL_ORDER, maxLevel, typeLabel } from '../lib/visual.js';
import { EntityIcon, LevelBadge } from './common.jsx';
import { ActiveAuthorisation, defaultChecked, ModuleList, modulesForType, RunButton, runPlan } from './Modules.jsx';

const COMMON_TYPES = ['person', 'organization', 'username', 'keyword'];

/** Order of the type menu: what was recognised, the types people mean most, then the rest. */
export function typeMenu(cands) {
  const seen = cands.map((c) => c.type);
  return [...new Set([...seen, ...COMMON_TYPES, ...ENTITY_TYPES.filter((x) => x !== 'file')])];
}

export function CountrySelect({ id, value, onChange }) {
  const { t, lang } = useT();
  const list = useMemo(() => countries(lang), [lang]);
  return (
    <div className="country">
      <label htmlFor={id}>{t('phone.noCountry')}</label>
      <select id={id} className="input small" value={value} onChange={(e) => onChange(e.target.value)}>
        {list.map((c) => <option key={c.code} value={c.code}>{c.name} (+{c.calling})</option>)}
      </select>
    </div>
  );
}

/** TopBar input: detect → type chip → suggestions → run. Enter starts indirect checks at once;
 *  anything that touches the target needs the run button (ux 14). */
export const OmniInput = forwardRef(function OmniInput({ modules, modulesError, reloadModules, ceiling, onRun,
  onOpenExternal, phoneCountry, onPhoneCountry, hasCase, onCaseSettings, onNewCase }, ref) {
  const { t, lang } = useT();
  const [text, setText] = useState('');
  const [det, setDet] = useState({ state: 'idle', cands: [], for: '' });
  // type chosen by hand {type, for}: kept while the text is edited, but only `for` was judged by a person.
  // `preset`: chosen before there was a text; `types`: the kinds a start tile stands for
  const [picked, setPicked] = useState(null);
  const [open, setOpen] = useState(false);
  const [catalog, setCatalog] = useState([]);
  const [chosen, setChosen] = useState({ list: null, set: null });     // checks changed by hand, for this list only
  const [authorised, setAuthorised] = useState(false);
  const [menu, setMenu] = useState(false);
  const [enter, setEnter] = useState(false);          // Enter was pressed before the type was known
  const wrap = useRef(null);
  const inputRef = useRef(null);
  const chipRef = useRef(null);
  const menuRef = useRef(null);
  const runRef = useRef(null);
  const ran = useRef({ text: '', type: null });       // the last run

  const query = text.trim();
  // an identity or payment number is never used unless a person chooses its type
  const pickedHere = !!query && picked?.for === query;
  const detected = det.for === query && det.state === 'detected';
  const sensitive = !!query && !pickedHere && detected && det.cands.some((c) => c.sensitive);
  const wanted = (detected && det.cands.find((c) => picked?.types?.includes(c.type))?.type) || picked?.type;
  const kept = pickedHere || det.state !== 'error' ? wanted : null;      // an unchecked text drops the choice
  const type = !query ? (picked?.preset && picked.type) || null : sensitive ? null : kept || localPathType(query) || prefixType(query) || det.cands[0]?.type || (det.state === 'idle' || det.state === 'detecting' ? null : 'keyword');
  const bad = !!type && detected && localPathType(query) === null && misfit(type, query, det.cands);
  const host = bad ? hostOf(type, query) : '';
  const country = phoneCountry || defaultCountry(lang);

  useEffect(() => {
    if (!query) { setDet({ state: 'idle', cands: [], for: '' }); setPicked((p) => (p?.preset ? { ...p, for: null } : null)); setEnter(false); return undefined; }
    setDet((d) => ({ ...d, state: 'detecting' }));
    const ctl = new AbortController();
    const timer = setTimeout(async () => {
      try {
        const cands = await api.get(`/api/detect?q=${encodeURIComponent(query)}`, { signal: ctl.signal });
        setDet({ state: 'detected', cands, for: query });
      } catch (e) {
        if (e.name !== 'AbortError') { setDet({ state: 'error', cands: [], for: query }); setEnter(false); setOpen(true); }
      }
    }, 200);
    return () => { clearTimeout(timer); ctl.abort(); };
  }, [query]);
  useEffect(() => {
    setCatalog([]);
    if (!type || !open) return undefined;
    const ctl = new AbortController();
    api.get(`/api/suggest?limit=8&q=${encodeURIComponent(type)}`, { signal: ctl.signal })
      .then((l) => setCatalog(Array.isArray(l) ? l : [])).catch(() => {});
    return () => ctl.abort();
  }, [type, open]);

  const list = useMemo(() => modulesForType(modules, type), [modules, type]);
  const usual = useMemo(() => {
    const allowed = list.filter((m) => LEVEL_ORDER[m.level] <= LEVEL_ORDER[ceiling]);
    const asked = list.some((m) => picked?.modules?.includes(m.name));       // a tool or a guide named its checks
    return asked ? new Set(allowed.filter((m) => m.available && picked.modules.includes(m.name)).map((m) => m.name)) : defaultChecked(allowed);
  }, [list, ceiling, picked?.modules]);
  // checks that a guide or the tools page asked for and that this case does not allow: said on top, never dropped silently
  const blocked = list.filter((m) => m.available && picked?.modules?.includes(m.name) && LEVEL_ORDER[m.level] > LEVEL_ORDER[ceiling]);
  const absent = list.filter((m) => !m.available && picked?.modules?.includes(m.name));
  const checked = chosen.list === list ? chosen.set : usual;
  const setChecked = (set) => setChosen({ list, set });
  useEffect(() => { setAuthorised(false); setChosen({ list: null, set: null }); }, [list, ceiling, picked?.modules]);
  const plan = runPlan(list, checked);
  const phone = type === 'phone' && needsCountry(query);

  useEffect(() => {
    const onDoc = (e) => { if (wrap.current && !wrap.current.contains(e.target)) { setOpen(false); setMenu(false); } };
    document.addEventListener('mousedown', onDoc);
    return () => document.removeEventListener('mousedown', onDoc);
  }, []);
  useEffect(() => { if (menu) menuRef.current?.querySelector('[aria-checked="true"], button')?.focus(); }, [menu]);

  useImperativeHandle(ref, () => ({
    focus: () => inputRef.current?.focus(),
    /** Put `value` into the input; `chooseType` opens the type menu on it. */
    fill: (value, chooseType = false) => {
      setPicked(null);
      setText(String(value).slice(0, 4096));
      inputRef.current?.focus();
      if (chooseType) setMenu(true); else setOpen(true);
    },
    /** A start tile: set the type and show an example. Text that was not used yet stays, and so does the value of the last
     *  run when it has one of `types`: the next step of a guide is about the same thing. `modules`: only these checks. */
    choose: (types, mods) => {
      const again = !!query && ran.current.text === query && types.includes(ran.current.type);
      const keep = again || (!!query && ran.current.text !== query);
      if (!keep) setText('');
      setPicked(types.length ? { type: again ? ran.current.type : types[0], types, modules: mods, for: keep ? query : null, preset: true } : null);
      setMenu(false);
      setOpen(keep || (modules || []).some((m) => mods?.includes(m.name) && (!m.available || LEVEL_ORDER[m.level] > LEVEL_ORDER[ceiling])));
      inputRef.current?.focus();
      if (again) inputRef.current?.select();          // typing replaces it
    },
  }));

  // the type must be known for this text: chosen for it, a file path, or looked at by the engine
  const ready = !!type && (pickedHere || localPathType(query) !== null || (det.for === query && det.state !== 'detecting'));
  const run = () => {
    if (!query || !ready || bad || !plan.n || (plan.level === 'active' && !authorised)) return;
    const found = det.for === query ? det.cands.find((c) => c.type === type) : null;
    const body = { input: found?.value || asType(type, query), modules: plan.names, level: plan.level, authorised };
    // a file path is typed by the engine; so is a text that could not be checked here
    if (pickedHere || (detected && (picked || localPathType(query) === null))) body.type = type;
    if (phone) body.options = { phone_country: country };
    onRun(body);
    ran.current = { text: query, type };
    setPicked((p) => p && { ...p, preset: false });
    setOpen(false);
    setMenu(false);
  };
  // Enter: wait for the type, then start; never start something the target can see
  const submit = () => {
    if (!query) return;
    if (sensitive) { setEnter(false); setOpen(true); return; }
    if (!ready) { setEnter(true); return; }
    if (bad) { setOpen(true); return; }
    if (!plan.n || plan.level !== 'passive' || modulesError) { setOpen(true); setTimeout(() => runRef.current?.focus(), 0); return; }
    run();
  };
  useEffect(() => { if (enter && (ready || sensitive)) { setEnter(false); submit(); } }); // eslint-disable-line react-hooks/exhaustive-deps

  const pick = (ty) => { setPicked({ type: ty, for: query || null, preset: !query }); setMenu(false); setOpen(true); inputRef.current?.focus(); };
  const onKeyDown = (e) => {
    if (e.nativeEvent?.isComposing || e.keyCode === 229) return;        // Enter that ends a Hangul syllable
    if (e.key === 'Escape') { if (open || menu) e.stopPropagation(); if (menu) chipRef.current?.focus(); else if (e.target !== inputRef.current) inputRef.current?.focus(); setOpen(false); setMenu(false); }
    else if (e.key === 'Enter' && e.ctrlKey) { e.preventDefault(); run(); }
    else if (e.key === 'Enter' && e.target === inputRef.current) { e.preventDefault(); submit(); }
    else if (e.key === 'ArrowDown' && e.target === inputRef.current) { e.preventDefault(); setMenu(false); setOpen(true); }
  };
  const onMenuKey = (e) => {
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return;
    e.preventDefault();
    const items = [...menuRef.current.querySelectorAll('button')];
    const i = items.indexOf(document.activeElement);
    const next = { ArrowDown: (i + 1) % items.length, ArrowUp: (i - 1 + items.length) % items.length, Home: 0, End: items.length - 1 }[e.key];
    items[next].focus();
  };
  /** The host of the pasted address instead of the address, for the same checks. */
  const useHost = () => { setPicked((p) => ({ ...p, type, for: host })); setText(host); setOpen(true); inputRef.current?.focus(); };
  const show = open && !menu && (!!query || blocked.length > 0 || absent.length > 0);
  const example = !query && type && t(`ex.${type}`) !== `ex.${type}` ? t(`ex.${type}`) : '';

  return (
    <div className="omni" ref={wrap} onKeyDown={onKeyDown}>
      <div className="omni-field">
        {(type || sensitive) && (
          <button type="button" ref={chipRef} className="type-chip" aria-haspopup="menu" aria-expanded={menu}
            aria-label={type ? t('omni.type', { type: typeLabel(type, lang) }) : t('omni.typeMenu')} onClick={() => setMenu((v) => !v)}>
            {det.state === 'detecting' && !picked ? <span className="spinner" aria-hidden="true" /> : type ? <EntityIcon type={type} size={14} /> : <span aria-hidden="true">⚠</span>}
            <span>{type ? typeLabel(type, lang) : t('omni.typeMenu')}</span><span aria-hidden="true">▾</span>
          </button>
        )}
        <input ref={inputRef} type="text" value={text} spellCheck={false} autoComplete="off"
          aria-label={t('omni.label')} placeholder={example || t('omni.placeholder')} maxLength={4096}
          aria-invalid={bad || undefined} aria-describedby={bad && show ? 'omni-hint' : undefined}
          onChange={(e) => { setText(e.target.value); setOpen(true); setMenu(false); }} onClick={() => { if (query) setOpen(true); setMenu(false); }} />
        {(text || type) && <button type="button" className="btn ghost icon-btn" aria-label={t('common.close')} onClick={() => { setText(''); setPicked(null); setOpen(false); setMenu(false); inputRef.current?.focus(); }}>✕</button>}
        <kbd className="omni-kbd" aria-hidden="true">/</kbd>
      </div>
      {menu && (type || sensitive) && (
        <ul className="menu type-menu" role="menu" aria-label={t('omni.typeMenu')} ref={menuRef} onKeyDown={onMenuKey}>
          {typeMenu(det.cands).map((ty) => (
            <li key={ty} role="none">
              <button type="button" role="menuitemradio" aria-checked={ty === type} tabIndex={-1} onClick={() => pick(ty)}>
                <EntityIcon type={ty} size={14} /> {typeLabel(ty, lang)}
              </button>
            </li>
          ))}
        </ul>
      )}
      {show && (
        <div className="popover suggestion-panel" role="dialog" aria-label={t('omni.label')}>
          {blocked.length > 0 && !bad && <Blocked list={blocked} hasCase={hasCase} onCaseSettings={() => { setOpen(false); onCaseSettings(); }}
            onNewCase={() => { setOpen(false); onNewCase(); }} />}
          {absent.length > 0 && !bad && <p className="banner warn" role="status">{t('sugg.absent', { names: absent.map((m) => visible(moduleTitle(m.name, lang, [m]))).join(', ') })}</p>}
          {det.state === 'error' && <p className="inline-error">{t('omni.detectFailed')}</p>}
          {sensitive && <p className="banner warn">{t('omni.sensitive')} <button type="button" className="btn secondary small" onClick={() => setMenu(true)}>{t('omni.typeMenu')}</button></p>}
          {bad && <p className="banner warn omni-hint" id="omni-hint" role="status"><span>{host ? t('omni.host', { host: visible(host) }) : t(hintKey(type))}</span>
            {host && <button type="button" className="btn primary small" onClick={useHost}>{t('omni.useHost')}</button>}
            <button type="button" className="btn secondary small" onClick={() => setMenu(true)}>{t('run.chooseType')}</button></p>}
          {phone && !bad && <CountrySelect id="omni-country" value={country} onChange={onPhoneCountry} />}
          {query && type && !bad && <ModuleList type={type} list={list} ceiling={ceiling} checked={checked} setChecked={setChecked}
            error={modulesError} onRetry={reloadModules} onChooseType={() => setMenu(true)} />}
          {!bad && <ActiveAuthorisation plan={plan} authorised={authorised} setAuthorised={setAuthorised} />}
          {query && !bad && <CatalogList items={catalog} onOpenExternal={onOpenExternal} />}
          {query && !bad && <div className="panel-footer">
            <span className="muted">{t('sugg.ceiling')} <LevelBadge level={ceiling} /></span>
            <RunButton plan={plan} onRun={run} busy={!ready || (plan.level === 'active' && !authorised)} buttonRef={runRef} />
          </div>}
        </div>
      )}
    </div>
  );
});

/** Why the check of this step cannot be chosen here, and the way to allow it. */
function Blocked({ list, hasCase, onCaseSettings, onNewCase }) {
  const { t, lang } = useT();
  const names = list.map((m) => visible(moduleTitle(m.name, lang, [m]))).join(', ');
  const level = t(`level.${maxLevel(list.map((m) => m.level))}.word`);
  return (
    <div className="banner warn omni-hint" role="status">
      <span>{t(hasCase ? 'sugg.blocked' : 'sugg.blockedNoCase', { names, level })}</span>
      <button type="button" className="btn secondary small" onClick={hasCase ? onCaseSettings : onNewCase}>{t(hasCase ? 'sugg.toSettings' : 'top.newCase')}</button>
    </div>
  );
}

function CatalogList({ items, onOpenExternal }) {
  const { t } = useT();
  if (!items.length) return null;
  return (
    <section className="catalog">
      <h3>{t('sugg.catalog')}</h3>
      <ul>
        {items.map((c) => (
          <li key={c.id} className="catalog-row">
            <span className="catalog-name">{visible(c.name)}</span>
            <span className="muted"> · {visible(c.category)}</span>
            {(c.flags || []).includes('hidden-gem') && <span className="gem-badge">◆ {t('sugg.gem')}</span>}
            {c.integration && !c.integration.planned && <span className="int-badge">{t('sugg.integrated')}</span>}
            <span className="catalog-desc muted">{visible(String(c.description || '').slice(0, 160))}</span>
            <button type="button" className="btn ghost" onClick={() => onOpenExternal(c.url)}>{t('common.open')}</button>
          </li>
        ))}
      </ul>
    </section>
  );
}
