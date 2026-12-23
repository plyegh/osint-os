import logoMark from '../../../os/overlay/includes.chroot/usr/share/osint-os/branding/logo-mark.svg';
import { useT } from '../lib/i18n.js';
import { LevelBadge, StateIcon } from './common.jsx';

export const PAGES = [
  ['cases', '▣', 'Alt+1'], ['investigate', '◎', 'Alt+2'], ['evidence', '▤', 'Alt+3'],
  ['timeline', '≡', 'Alt+4'], ['reports', '▧', 'Alt+5'], ['settings', '⚙', 'Alt+6'],
];

export function TopBar({ cases, caseName, onCase, onNewCase, omni, addFiles, netMode, secState, pending, onApprovals,
  aiOpen, onToggleAI, onSettings }) {
  const { t } = useT();
  return (
    <header className="topbar">
      <img src={logoMark} alt="" className="mark" width="28" height="28" />
      <label className="sr-only" htmlFor="case-switch">{t('top.case')}</label>
      <select id="case-switch" className="case-switch" value={caseName || ''} onChange={(e) => {
        if (e.target.value === '__new__') onNewCase(); else onCase(e.target.value || null);
      }}>
        <option value="">{t('top.noCase')}</option>
        {cases.map((c) => <option key={c.name} value={c.name}>{c.name}</option>)}
        <option value="__new__">{t('top.newCase')}</option>
      </select>
      {omni}
      {addFiles}
      <div className="topbar-right">
        <button type="button" className={`pill net-${netMode}`} onClick={onSettings} title={t(`net.${netMode}`)}
          aria-label={`${t('net.label')}: ${t(`net.${netMode}`)}`}>
          <span className="dot" aria-hidden="true">●</span> {t(`net.${netMode}.short`)}
        </button>
        <button type="button" className={`pill sec-${secState}`} onClick={onSettings}
          aria-label={`${t('sec.label')}: ${t(`sec.${secState}`)}`} title={t('sec.label')}>
          <StateIcon state={secState} /> {t(`sec.${secState}`)}
        </button>
        <button type="button" className={`pill approvals ${pending ? 'has-pending' : ''}`} onClick={onApprovals}
          aria-label={t('appr.counter', { n: pending })} aria-keyshortcuts="Control+Shift+A">
          ⚑ {pending}
        </button>
        <button type="button" className={`pill ${aiOpen ? 'on' : ''}`} aria-pressed={aiOpen} onClick={onToggleAI}
          title={t('ai.toggle')} aria-keyshortcuts="Control+J">AI</button>
      </div>
    </header>
  );
}

export function NavRail({ route, go, hasCase }) {
  const { t } = useT();
  return (
    <nav className="navrail" aria-label="Main">
      <ul>
        {PAGES.map(([id, glyph, keys]) => {
          const needsCase = !['cases', 'settings'].includes(id);
          return (
            <li key={id}>
              <button type="button" className={`nav-item ${route === id ? 'active' : ''}`} onClick={() => go(id)}
                aria-current={route === id ? 'page' : undefined} aria-keyshortcuts={keys.replace('Alt+', 'Alt+')}
                disabled={needsCase && !hasCase} title={`${t(`nav.${id}`)} (${keys})`}>
                <span aria-hidden="true" className="nav-glyph">{glyph}</span>
                <span className="nav-label">{t(`nav.${id}`)}</span>
              </button>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}

export function StatusBar({ run, ceiling, netMode, utc, setUtc, onStop }) {
  const { t } = useT();
  let state = t('status.idle');
  let pct = null;
  if (run) {
    const p = { done: run.modules_done, total: run.modules_total, n: run.entities, errors: run.errors };
    state = run.done ? t('status.finished', p) : t('status.running', p);
    pct = run.modules_total ? Math.round((100 * run.modules_done) / run.modules_total) : 0;
  }
  return (
    <footer className="statusbar">
      <span>{state}</span>
      {run && !run.done && (
        <>
          <progress max="100" value={pct} aria-label={state} />
          <button type="button" className="btn ghost small" onClick={onStop}>{t('status.stop')}</button>
        </>
      )}
      <span className="sep" aria-hidden="true">·</span>
      <span>{t('status.level', { level: '' })}<LevelBadge level={ceiling} /></span>
      <span className="sep" aria-hidden="true">·</span>
      <span>{t('status.net', { mode: t(`net.${netMode}.short`) })}</span>
      <span className="spacer" />
      <button type="button" className="btn ghost small" onClick={() => setUtc(!utc)} aria-pressed={utc}>
        {utc ? t('status.utc') : t('status.local')}
      </button>
    </footer>
  );
}
