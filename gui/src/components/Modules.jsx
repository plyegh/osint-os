import { useT } from '../lib/i18n.js';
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

export function ModuleList({ type, list, ceiling, checked, setChecked, error, onRetry }) {
  const { t, lang } = useT();
  if (error) {
    return <p className="inline-error">{t('sugg.modulesError')} <button type="button" className="btn ghost" onClick={onRetry}>{t('common.retry')}</button></p>;
  }
  const toggle = (name) => {
    const next = new Set(checked);
    if (next.has(name)) next.delete(name); else next.add(name);
    setChecked(next);
  };
  return (
    <section aria-label={t('sugg.modulesFor', { type: typeLabel(type, lang) })}>
      <div className="section-head">
        <h3>{t('sugg.modulesFor', { type: typeLabel(type, lang) })}</h3>
        <span className="muted">{t('sugg.selected', { n: checked.size, total: list.length })}</span>
      </div>
      {list.length === 0 && <p className="muted">{t('sugg.noModules')}</p>}
      <ul className="module-list">
        {list.map((m) => {
          const above = LEVEL_ORDER[m.level] > LEVEL_ORDER[ceiling];
          const disabled = above || !m.available;
          const id = `mod-${type}-${m.name}`;
          return (
            <li key={m.name} className={`module-row ${disabled ? 'disabled' : ''}`}>
              <input id={id} type="checkbox" checked={checked.has(m.name)} disabled={disabled}
                onChange={() => toggle(m.name)} aria-describedby={`${id}-d`} />
              <label htmlFor={id} className="module-name">{visible(m.title || m.name)}</label>
              <span id={`${id}-d`} className="module-desc muted">
                {visible(m.description)}
                {!m.available && <> · {t('sugg.needs', { bins: (m.missing || []).join(', ') })}</>}
                {above && <span className="block warn-text">{t('sugg.above')}</span>}
              </span>
              <LevelBadge level={m.level} />
            </li>
          );
        })}
      </ul>
    </section>
  );
}

export function RunButton({ plan, onRun, busy, label }) {
  const { t } = useT();
  const key = plan.n === 0 ? 'run.none' : `run.${plan.level}`;
  const style = plan.level === 'active' ? 'danger' : plan.level === 'direct' ? 'warning' : 'primary';
  return (
    <button type="button" className={`btn ${plan.n ? style : 'primary'}`} disabled={!plan.n || busy}
      onClick={onRun} aria-keyshortcuts="Control+Enter">
      {label ? `${label} · ` : ''}{t(key, { n: plan.n })} <kbd>Ctrl ⏎</kbd>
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
