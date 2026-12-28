import { useT } from '../lib/i18n.js';
import { moduleDescription, moduleTitle } from '../lib/modules.js';
import { visible } from '../lib/safe.js';
import { LEVEL_ORDER, maxLevel, typeLabel } from '../lib/visual.js';
import { LevelBadge } from './common.jsx';

export function modulesForType(modules, type) {
  return (modules || []).filter((m) => (m.input_types || []).includes(type))
    .sort((a, b) => (LEVEL_ORDER[a.level] - LEVEL_ORDER[b.level]) || a.name.localeCompare(b.name));
}

/** Default selection: passive + available only (ux.md §3.2). */
export function defaultChecked(list) {
  return new Set(list.filter((m) => m.level === 'passive' && m.available).map((m) => m.name));
}

export function runPlan(list, checked) {
  const chosen = list.filter((m) => checked.has(m.name));
  return { names: chosen.map((m) => m.name), level: maxLevel(chosen.map((m) => m.level)), n: chosen.length };
}

function ModuleRow({ m, type, ceiling, checked, toggle }) {
  const { t, lang } = useT();
  const above = LEVEL_ORDER[m.level] > LEVEL_ORDER[ceiling];
  const id = `mod-${type}-${m.name}`;
  return (
    <li className={`module-row ${above || !m.available ? 'disabled' : ''}`}>
      <input id={id} type="checkbox" checked={checked.has(m.name)} disabled={above || !m.available}
        onChange={() => toggle(m.name)} aria-describedby={`${id}-d`} />
      <label htmlFor={id} className="module-name">{visible(moduleTitle(m.name, lang, [m]))}</label>
      <span id={`${id}-d`} className="module-desc muted">
        {visible(moduleDescription(m, lang))}
        {above && <span className="block warn-text">{t('sugg.above')}</span>}
      </span>
      <LevelBadge level={m.level} />
    </li>
  );
}

export function ModuleList({ type, list, ceiling, checked, setChecked, error, onRetry, onChooseType }) {
  const { t, lang } = useT();
  if (error) {
    return <p className="inline-error">{t('sugg.modulesError')} <button type="button" className="btn ghost" onClick={onRetry}>{t('common.retry')}</button></p>;
  }
  const toggle = (name) => {
    const next = new Set(checked);
    if (next.has(name)) next.delete(name); else next.add(name);
    setChecked(next);
  };
  const usable = list.filter((m) => m.available);
  const missing = list.filter((m) => !m.available);
  const row = (m) => <ModuleRow key={m.name} m={m} type={type} ceiling={ceiling} checked={checked} toggle={toggle} />;
  return (
    <section aria-label={t('sugg.modulesFor', { type: typeLabel(type, lang) })}>
      <div className="section-head">
        <h3>{t('sugg.modulesFor', { type: typeLabel(type, lang) })}</h3>
        {usable.length > 0 && <span className="muted">{t('sugg.selected', { n: checked.size, total: usable.length })}</span>}
      </div>
      {usable.length === 0 && (
        <p className="banner warn">{t('sugg.noModules')}
          {onChooseType && <button type="button" className="btn secondary small" onClick={onChooseType}>{t('run.chooseType')}</button>}</p>
      )}
      <ul className="module-list">{usable.map(row)}</ul>
      {missing.length > 0 && <details className="missing"><summary>{t('sugg.missing', { n: missing.length })}</summary><ul className="module-list">{missing.map(row)}</ul></details>}
      {usable.some((m) => m.name === 'person.maigret' && checked.has(m.name)) && <p className="small warn-text" data-testid="many-sites">{t('sugg.manySites')}</p>}
    </section>
  );
}

export function RunButton({ plan, onRun, busy, buttonRef }) {
  const { t } = useT();
  const key = plan.n === 0 ? 'run.none' : `run.${plan.level}`;
  const style = plan.level === 'active' ? 'danger' : plan.level === 'direct' ? 'warning' : 'primary';
  return (
    <button type="button" ref={buttonRef} className={`btn ${plan.n ? style : 'primary'}`} disabled={!plan.n || busy}
      onClick={onRun} aria-keyshortcuts="Control+Enter">
      {t(key, { n: plan.n })} <kbd>Ctrl ⏎</kbd>
    </button>
  );
}

export function ActiveAuthorisation({ plan, authorised, setAuthorised }) {
  const { t } = useT();
  if (plan.level !== 'active') return null;
  return (
    <div className="active-auth">
      <p className="muted">{t('sugg.activeScope')}</p>
      <label className="check">
        <input type="checkbox" checked={authorised} onChange={(e) => setAuthorised(e.target.checked)} />
        <span>{t('appr.authorised')}</span>
      </label>
    </div>
  );
}
