import { useEffect, useState } from 'react';
import logoMark from '../../../os/overlay/includes.chroot/usr/share/osint-os/branding/logo-mark.svg';
import { useT } from '../lib/i18n.js';
import { moduleTitle } from '../lib/modules.js';
import { PAGE_IDS } from '../lib/place.js';
import { elapsed, jobName, runName } from '../lib/run.js';
import { middle } from '../lib/safe.js';
import { caseLabel } from './Cases.jsx';
import { LevelBadge, StateIcon } from './common.jsx';

const GLYPHS = { start: '⌂', cases: '▣', investigate: '◎', guides: '☑\uFE0E', tools: '⚒\uFE0E', evidence: '▤', timeline: '≡', reports: '▧', settings: '⚙' };
export const PAGES = PAGE_IDS.map((id, i) => [id, GLYPHS[id], `Alt+${i + 1}`]);

/** `status`: {state: ok|attention|problem|unknown|loading, n: items to do}. */
export function TopBar({ cases, caseName, onCase, onNewCase, omni, addFiles, netMode, status, pending, onApprovals,
  aiOpen, onToggleAI, onSettings, onHelp }) {
  const { t } = useT();
  const loading = status.state === 'loading';
  const netWait = netMode === 'loading';              // each badge waits only for its own answer (contract 0.8.0, P3)
  const net = t(`net.${netMode}`);
  const sec = t(`sec.pill.${status.state}`, { n: status.n });
  return (
    <header className="topbar">
      <img src={logoMark} alt="" className="mark" width="28" height="28" />
      <label className="sr-only" htmlFor="case-switch">{t('top.case')}</label>
      <select id="case-switch" className="case-switch" value={caseName || ''} onChange={(e) => {
        if (e.target.value === '__new__') onNewCase(); else onCase(e.target.value || null);
      }}>
        <option value="">{t('top.noCase')}</option>
        {cases.filter((c) => !c.damaged && !c.unavailable).map((c) => <option key={c.name} value={c.name}>{caseLabel(c, cases, t)}</option>)}
        <option value="__new__">{t('top.newCase')}</option>
      </select>
      {omni}
      {addFiles}
      <div className="topbar-right">
        <button type="button" className={`pill net-${netMode} ${netWait ? 'loading' : ''}`} onClick={() => onSettings('network')} title={net}
          aria-label={`${t('net.label')}: ${net}`}>
          <span className="dot" aria-hidden="true">●</span> <span className="pill-text">{t(`net.${netMode}.short`)}</span>
        </button>
        <button type="button" className={`pill sec-${status.state} ${loading ? 'loading' : ''}`} onClick={() => onSettings('security')}
          aria-label={`${t('sec.label')}: ${sec}`} title={t('sec.label')}>
          {!loading && <StateIcon state={status.state} />} <span className="pill-text">{loading ? '…' : sec}</span>
        </button>
        <button type="button" className={`pill approvals ${pending ? 'has-pending' : ''}`} onClick={onApprovals}
          aria-label={t('appr.counter', { n: pending })} title={t('appr.counter', { n: pending })} aria-keyshortcuts="Control+Shift+A">
          ⚑ {pending}
        </button>
        <button type="button" className={`pill ${aiOpen ? 'on' : ''}`} aria-pressed={aiOpen} onClick={onToggleAI}
          title={t('ai.toggle')} aria-keyshortcuts="Control+J">AI</button>
        <button type="button" className="pill" onClick={onHelp} title={t('help.button')} aria-label={t('help.button')} aria-keyshortcuts="?">?</button>
      </div>
    </header>
  );
}

/** `news`: changes that repeated checks found and nobody has looked at yet; they are in the history. */
export function NavRail({ route, go, hasCase, news = 0 }) {
  const { t } = useT();
  return (
    <nav className="navrail" aria-label={t('nav.label')}>
      <ul>
        {PAGES.map(([id, glyph, keys]) => {
          const needsCase = ['investigate', 'evidence', 'timeline', 'reports'].includes(id);
          return (
            <li key={id}>
              <button type="button" className={`nav-item ${route === id ? 'active' : ''}`} onClick={() => (id === 'timeline' && news ? go(id, 'changes') : go(id))}
                aria-current={route === id ? 'page' : undefined} aria-keyshortcuts={keys}
                disabled={needsCase && !hasCase} title={`${t(`nav.${id}`)} (${keys})`}>
                <span aria-hidden="true" className="nav-glyph">{glyph}</span>
                <span className="nav-label">{t(`nav.${id}`)}</span>
                {id === 'timeline' && news > 0 && <span className="count-badge nav-news"><span aria-hidden="true">{news > 99 ? '99+' : news}</span><span className="sr-only">{t('nav.news', { n: news })}</span></span>}
              </button>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}

/** What is running now and for how long; `queue` = {i, n, waiting}: what waits behind it. `caseTitle`: it belongs to another case. */
export function RunStrip({ run, queue, caseTitle, modules, onSkip, onStop }) {
  const { t, lang } = useT();
  const [now, setNow] = useState(() => Date.now() / 1000);
  const live = !!run && !run.done;
  useEffect(() => {
    if (!live) return undefined;
    setNow(Date.now() / 1000);
    const id = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(id);
  }, [live, run?.run_id]);
  if (!live) return null;
  // the check that started last says most about what is slow now
  const active = run.active.at(-1);
  const key = `run.now.${active}`;
  const known = active && t(key) !== key;
  const doing = !active ? t('run.preparing') : known ? t(key) : moduleTitle(active, lang, modules);
  const pct = run.modules_total ? Math.round((100 * run.modules_done) / run.modules_total) : 0;
  const many = queue && queue.n > 1;
  const waiting = queue?.waiting || [];
  return (
    <div className="run-strip">
      <span className="spinner" aria-hidden="true" />
      {many && <strong className="run-nth">{t('run.nth', queue)}</strong>}
      <span className="run-input">{middle(runName(run), 40)}{caseTitle && <span className="muted"> · {t('appr.case', { name: middle(caseTitle, 30) })}</span>}</span>
      <span className="muted">{doing}</span>
      <progress max="100" value={pct} aria-label={t('status.running', { done: run.modules_done, total: run.modules_total })} />
      <span className="mono small elapsed">{elapsed(now - run.started)}</span>
      <span className="spacer" />
      {waiting.length > 0 && <span className="muted run-waiting">{t('run.waitingFor', { n: waiting.length, name: middle(jobName(waiting[0]), 30) })}</span>}
      {waiting.length > 0 && <button type="button" className="btn ghost small" onClick={onSkip}>{t('run.skip')}</button>}
      <button type="button" className="btn secondary small" onClick={onStop}>{waiting.length > 0 ? t('run.stopAll') : t('status.stop')}</button>
    </div>
  );
}

export function StatusBar({ run, ceiling, netMode, tz, onTime, live }) {
  const { t } = useT();
  let state = t('status.idle');
  if (run && !run.done) state = t('status.running', { done: run.modules_done, total: run.modules_total });
  return (
    <footer className="statusbar">
      <span>{state}</span>
      <span className="sep" aria-hidden="true">·</span>
      <span>{t('status.level')}</span><LevelBadge level={ceiling} />
      <span className="sep" aria-hidden="true">·</span>
      <span>{t(`net.${netMode}.short`)}</span>
      {live && <><span className="sep" aria-hidden="true">·</span><span className="live-note" title={t('live.text')}>{t('live.short')}</span></>}
      <span className="spacer" />
      <button type="button" className="btn ghost small" onClick={onTime} title={t('status.timeHint')}>
        {t('status.time', { zone: tz })}
      </button>
    </footer>
  );
}
