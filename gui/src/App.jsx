import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { addAndRun, AddFilesButton } from './components/AddFiles.jsx';
import { AIPanel } from './components/AIPanel.jsx';
import { CasesPage, NewCaseDialog } from './components/Cases.jsx';
import { Dialog, ExternalLinkDialog, Toasts } from './components/common.jsx';
import { GraphView, ResultsSheet, TableView } from './components/Graph.jsx';
import { Inspector } from './components/Inspector.jsx';
import { ActiveAuthorisation, defaultChecked, ModuleList, modulesForType, RunButton, runPlan } from './components/Modules.jsx';
import { OmniInput } from './components/Omni.jsx';
import { EvidencePage, ReportsPage, TimelinePage } from './components/Pages.jsx';
import { SettingsPage } from './components/Settings.jsx';
import { NavRail, PAGES, StatusBar, TopBar } from './components/Shell.jsx';
import { api, onAuthLost, path, uploadFile } from './lib/api.js';
import { I18nContext, translate, useT } from './lib/i18n.js';
import { middle, suggestCaseName, visible } from './lib/safe.js';
import { LEVEL_ORDER } from './lib/visual.js';

const emptyGraph = () => ({ nodes: new Map(), edges: new Map(), reset: true });
const isTyping = (el) => el && (['input', 'textarea', 'select'].includes(el.tagName.toLowerCase()) || el.isContentEditable);

function parseHash() {
  const [, route = 'cases', sub = ''] = (window.location.hash || '#/cases').split('/');
  return { route: PAGES.some(([p]) => p === route) ? route : 'cases', sub };
}

export default function App() {
  const [prefs, setPrefsState] = useState({ lang: 'en', reduceMotion: false, utc: false, ceilings: {}, lastCase: null });
  const [loc, setLoc] = useState(parseHash);
  const [sessionLost, setSessionLost] = useState(false);
  const [version, setVersion] = useState('');
  const [cases, setCases] = useState([]);
  const [casesState, setCasesState] = useState({ loading: true, error: null });
  const [caseName, setCaseName] = useState(null);
  const [caseInfo, setCaseInfo] = useState(null);
  const [system, setSystem] = useState(null);
  const [systemError, setSystemError] = useState(false);
  const [modules, setModules] = useState([]);
  const [modulesError, setModulesError] = useState(false);
  const [approvals, setApprovals] = useState([]);
  const [approvalsError, setApprovalsError] = useState(false);
  const [receipts, setReceipts] = useState([]);
  const [graph, setGraph] = useState(emptyGraph);
  const [dataVersion, setDataVersion] = useState(0);
  const [selected, setSelected] = useState(null);
  const [view, setView] = useState('graph');
  const [dock, setDock] = useState({ open: true, tab: 'inspector' });
  const [run, setRun] = useState(null);
  const [results, setResults] = useState([]);
  const [toasts, setToasts] = useState([]);
  const [extUrl, setExtUrl] = useState(null);
  const [newCase, setNewCase] = useState(null);      // {name, pendingRun, pendingFiles}
  const [adding, setAdding] = useState(false);
  const [pivotFor, setPivotFor] = useState(null);
  const [showKeys, setShowKeys] = useState(false);
  const [announce, setAnnounce] = useState('');
  const [evidenceFocus, setEvidenceFocus] = useState(null);

  const omniRef = useRef(null);
  const graphApi = useRef(null);
  const queueRef = useRef(null);
  const composerRef = useRef(null);
  const pending = useRef({ nodes: [], edges: [], timer: null });
  const esRef = useRef(null);
  const runEnd = useRef(null);      // resolves the promise of the followed run
  const announceAt = useRef(0);
  const announceAcc = useRef({ n: 0, errors: 0 });

  const t = useCallback((k, p) => translate(prefs.lang, k, p), [prefs.lang]);
  const i18n = useMemo(() => ({ lang: prefs.lang, t }), [prefs.lang, t]);
  const ceiling = (caseName && prefs.ceilings[caseName]) || 'passive';
  const netMode = system?.net?.mode || 'unknown';
  const secState = systemError ? 'unknown' : system?.doctor?.overall || 'unknown';
  const pendingCount = approvals.filter((a) => a.status === 'pending').length;

  const toast = useCallback((text, kind = 'info') => {
    const id = Math.random().toString(36).slice(2);
    setToasts((xs) => [...xs.slice(-3), { id, text, kind }]);
    setTimeout(() => setToasts((xs) => xs.filter((x) => x.id !== id)), 8000);
  }, []);

  const setPrefs = useCallback((patch) => {
    setPrefsState((p) => {
      const next = { ...p, ...patch };
      api.put('/api/prefs', next).catch(() => {});
      return next;
    });
  }, []);

  // ------------------------------------------------------------------ bootstrap
  useEffect(() => onAuthLost(() => setSessionLost(true)), []);
  useEffect(() => {
    const onHash = () => setLoc(parseHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);
  useEffect(() => {
    document.documentElement.lang = prefs.lang;
    document.documentElement.classList.toggle('reduce-motion', !!prefs.reduceMotion);
  }, [prefs.lang, prefs.reduceMotion]);

  const loadCases = useCallback(async () => {
    try {
      setCases(await api.get('/api/cases'));
      setCasesState({ loading: false, error: null });
    } catch (e) {
      setCasesState({ loading: false, error: e.message });
    }
  }, []);
  const loadSystem = useCallback(async (refresh = false) => {
    try {
      setSystem(await api.get(`/api/system${refresh ? '?refresh=true' : ''}`));
      setSystemError(false);
    } catch {
      setSystemError(true);
    }
  }, []);
  const loadModules = useCallback(() => {
    api.get('/api/modules').then((m) => { setModules(m); setModulesError(false); }).catch(() => setModulesError(true));
  }, []);
  const loadApprovals = useCallback(async () => {
    try {
      setApprovals(await api.get('/api/approvals'));
      setApprovalsError(false);
    } catch {
      setApprovalsError(true);       // fail closed: nothing can be approved without the list
      setApprovals([]);
    }
  }, []);

  useEffect(() => {
    api.get('/api/health').then((h) => setVersion(h.version)).catch(() => {});
    api.get('/api/prefs').then((p) => { setPrefsState((cur) => ({ ...cur, ...p })); if (p.lastCase) setCaseName(p.lastCase); }).catch(() => {});
    loadCases();
    loadSystem();
    loadModules();
    loadApprovals();
    const id = setInterval(loadApprovals, 5000);
    return () => clearInterval(id);
  }, [loadCases, loadSystem, loadModules, loadApprovals]);

  // ------------------------------------------------------------------ case data
  const loadGraph = useCallback(async (name, reset) => {
    if (!name) { setGraph(emptyGraph()); return; }
    try {
      const [ents, g] = await Promise.all([
        api.get(`/api/cases/${encodeURIComponent(name)}/entities?limit=10000`),
        api.get(`/api/cases/${encodeURIComponent(name)}/graph`),
      ]);
      const nodes = new Map(ents.map((e) => [e.id, e]));
      const edges = new Map(g.edges.map(({ data: d }) => [d.id, { id: d.id, src: d.source, dst: d.target, kind: d.kind }]));
      setGraph({ nodes, edges, reset });
    } catch {
      setGraph(emptyGraph());
    }
  }, []);

  useEffect(() => {
    setSelected(null);
    setResults([]);
    setCaseInfo(null);
    if (!caseName) { setGraph(emptyGraph()); return; }
    api.get(path.case(caseName)).then(setCaseInfo).catch(() => { setCaseName(null); });
    loadGraph(caseName, true);
  }, [caseName, loadGraph]);

  const go = useCallback((route, sub = '') => { window.location.hash = `#/${route}${sub ? `/${sub}` : ''}`; }, []);
  const openCase = useCallback((name) => {
    setCaseName(name);
    setPrefs({ lastCase: name });
    if (name) go('investigate');
  }, [go, setPrefs]);

  // ------------------------------------------------------------------ runs (SSE)
  const flush = useCallback(() => {
    const p = pending.current;
    p.timer = null;
    if (!p.nodes.length && !p.edges.length) return;
    const nodes = p.nodes.splice(0);
    const edges = p.edges.splice(0);
    setGraph((g) => {
      const n2 = new Map(g.nodes);
      const e2 = new Map(g.edges);
      nodes.forEach((n) => n2.set(n.id, n));
      edges.forEach((e) => e2.set(e.id, e));
      return { nodes: n2, edges: e2, reset: false };
    });
  }, []);

  const followRun = useCallback((name, runId) => new Promise((resolve) => {
    esRef.current?.close();
    runEnd.current?.(false);      // another run takes the view
    runEnd.current = resolve;
    setRun({ run_id: runId, case: name, modules_total: 0, modules_done: 0, entities: 0, errors: 0, done: false });
    setResults([]);
    const es = new EventSource(path.runEvents(name, runId));
    esRef.current = es;
    let seq = 0;
    es.addEventListener('run', (m) => {
      let ev;
      try { ev = JSON.parse(m.data); } catch { return; }
      const d = ev.data || {};
      setRun((r) => {
        if (!r) return r;
        const x = { ...r };
        if (ev.kind === 'started') x.modules_total = (d.modules || []).length;
        if (ev.kind === 'module_finished' || ev.kind === 'module_error') x.modules_done += 1;
        if (ev.kind === 'module_error') x.errors += 1;
        if (ev.kind === 'entity') x.entities += 1;
        return x;
      });
      if (ev.kind === 'entity') { pending.current.nodes.push(d); announceAcc.current.n += 1; }
      if (ev.kind === 'relation') pending.current.edges.push({ id: d.id, src: d.src, dst: d.dst, kind: d.kind });
      if (ev.kind === 'module_error') announceAcc.current.errors += 1;
      if (!pending.current.timer) pending.current.timer = setTimeout(flush, 300);
      if (['entity', 'relation', 'module_error', 'module_finished', 'log', 'module_started'].includes(ev.kind)) {
        seq += 1;
        const key = `${m.lastEventId || seq}`;
        setResults((rs) => [{ key, kind: ev.kind, module: ev.module, data: d, fresh: true }, ...rs].slice(0, 500));
        setTimeout(() => setResults((rs) => rs.map((r) => (r.key === key ? { ...r, fresh: false } : r))), 2000);
      }
      if (Date.now() - announceAt.current > 5000 && (announceAcc.current.n || announceAcc.current.errors)) {
        setAnnounce(translate(prefs.lang, 'run.announce', announceAcc.current));
        announceAcc.current = { n: 0, errors: 0 };
        announceAt.current = Date.now();
      }
    });
    es.addEventListener('end', (m) => {
      es.close();
      let s = {};
      try { s = JSON.parse(m.data); } catch { /* ignore */ }
      setRun((r) => ({ ...(r || {}), ...s, done: true }));
      flush();
      toast(translate(prefs.lang, 'run.finished', { total: s.modules_total ?? 0, errors: s.errors ?? 0, n: s.entities ?? 0 }),
        s.errors ? 'warn' : 'ok');
      loadGraph(name, false);
      setDataVersion((v) => v + 1);
      api.get(path.case(name)).then(setCaseInfo).catch(() => {});
      loadCases();
      resolve(true);
    });
    es.onerror = () => {
      if (es.readyState !== EventSource.CLOSED) return;
      setRun((r) => (r ? { ...r, done: true } : r));
      resolve(false);
    };
  }), [flush, loadGraph, loadCases, toast, prefs.lang]);
  useEffect(() => () => esRef.current?.close(), []);

  const startRun = useCallback(async (name, body, kind = 'runs') => {
    try {
      const r = await api.post(`/api/cases/${encodeURIComponent(name)}/${kind}`, body);
      const ended = followRun(name, r.run_id);
      go('investigate');
      return await ended;
    } catch (e) {
      toast(translate(prefs.lang, 'run.failed', { msg: e.message }), 'error');
      return false;
    }
  }, [followRun, go, toast, prefs.lang]);

  const onOmniRun = useCallback(({ input, modules: mods, level, authorised }) => {
    const body = { input, modules: mods, level_max: level, authorised };
    if (!caseName) { setNewCase({ name: suggestCaseName(input), pendingRun: body }); return; }
    startRun(caseName, body);
  }, [caseName, startRun]);

  const addFiles = useCallback(async (files, name = caseName) => {
    if (!name) { setNewCase({ name: '', pendingFiles: files }); return; }
    setAdding(true);
    try {
      const failed = await addAndRun(files, {
        upload: (f) => uploadFile(name, f),
        run: (input) => { setAdding(false); return startRun(name, { input, level_max: 'passive' }); },
      });
      if (failed.length) {
        const names = failed.map((f) => visible(middle(f.name, 40)) + (f.reason ? ` (${visible(f.reason)})` : '')).join(', ');
        toast(translate(prefs.lang, 'files.notAnalysed', { names }), 'error');
      }
    } finally {
      setAdding(false);
    }
  }, [caseName, startRun, toast, prefs.lang]);

  const stopRun = useCallback(() => {
    if (run && !run.done) api.post(`/api/cases/${encodeURIComponent(run.case)}/runs/${encodeURIComponent(run.run_id)}/cancel`).catch(() => {});
  }, [run]);

  // ------------------------------------------------------------------ approvals (human path)
  const resolveApproval = useCallback(async (a, action, { authorised }) => {
    try {
      const res = action === 'approve'
        ? await api.post(`/api/approvals/${encodeURIComponent(a.id)}/approve`, { confirm: a.confirm, authorised, case: a.case })
        : await api.post(`/api/approvals/${encodeURIComponent(a.id)}/deny`, { case: a.case });
      setReceipts((rs) => [...rs.slice(-4), res]);
    } finally {
      loadApprovals();
    }
  }, [loadApprovals]);

  const focusQueue = useCallback(() => {
    setDock({ open: true, tab: 'ai' });
    setTimeout(() => queueRef.current?.querySelector('.appr-actions button')?.focus(), 50);
  }, []);

  // ------------------------------------------------------------------ keyboard (ux.md §9)
  useEffect(() => {
    const onKey = (e) => {
      const typing = isTyping(document.activeElement);
      if ((e.key === 'k' && e.ctrlKey) || (e.key === '/' && !typing)) { e.preventDefault(); omniRef.current?.focus(); return; }
      if (e.altKey && /^[1-6]$/.test(e.key)) { e.preventDefault(); go(PAGES[Number(e.key) - 1][0]); return; }
      if (e.ctrlKey && e.shiftKey && (e.key === 'A' || e.key === 'a')) { e.preventDefault(); focusQueue(); return; }
      if (e.ctrlKey && (e.key === 'j' || e.key === 'J')) { e.preventDefault(); setDock((d) => ({ open: !(d.open && d.tab === 'ai'), tab: 'ai' })); return; }
      if (e.ctrlKey && (e.key === 'i' || e.key === 'I')) { e.preventDefault(); setDock((d) => ({ open: !(d.open && d.tab === 'inspector'), tab: 'inspector' })); return; }
      if (e.ctrlKey && e.key === 'f' && loc.route === 'investigate') { e.preventDefault(); document.getElementById('graph-find')?.focus(); return; }
      if (typing || e.ctrlKey || e.altKey || e.metaKey) return;
      if (e.key === '?') { setShowKeys(true); return; }
      if (loc.route !== 'investigate' || view !== 'graph') return;
      const g = graphApi.current;
      if (!g) return;
      if (e.key === 'f' || e.key === 'F') g.fit();
      else if (e.key === '+' || e.key === '=') g.zoom(1.25);
      else if (e.key === '-') g.zoom(0.8);
      else if (e.key === 'l' || e.key === 'L') g.relayout();
      else if (e.key === 'h' || e.key === 'H') g.hideSelected();
      else if ((e.key === 'p' || e.key === 'P') && selected) setPivotFor(selected);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [go, focusQueue, loc.route, view, selected]);

  const selectEntity = useCallback((id) => {
    setSelected(id);
    if (id) setDock((d) => (d.open && d.tab === 'ai' ? d : { open: true, tab: 'inspector' }));
  }, []);

  // ------------------------------------------------------------------ render
  if (sessionLost) {
    return (
      <I18nContext.Provider value={i18n}>
        <main className="session-lost"><h1>{t('err.session')}</h1><p className="muted">{t('err.sessionHint')}</p></main>
      </I18nContext.Provider>
    );
  }
  const needsCase = ['investigate', 'evidence', 'timeline', 'reports'].includes(loc.route);
  const route = needsCase && !caseName ? 'cases' : loc.route;

  return (
    <I18nContext.Provider value={i18n}>
      <a href="#main" className="skip-link" onClick={(e) => { e.preventDefault(); document.getElementById('main')?.focus(); }}>{t('skip')}</a>
      <div className={`app ${dock.open ? 'dock-open' : ''}`}>
        <TopBar cases={cases} caseName={caseName} onCase={openCase} onNewCase={() => setNewCase({ name: '' })}
          omni={<OmniInput ref={omniRef} modules={modules} modulesError={modulesError} reloadModules={loadModules}
            ceiling={ceiling} onRun={onOmniRun} onOpenExternal={setExtUrl} />}
          addFiles={<AddFilesButton onFiles={(files) => addFiles(files)} busy={adding} />}
          netMode={netMode} secState={secState} pending={pendingCount} onApprovals={focusQueue}
          aiOpen={dock.open && dock.tab === 'ai'} onToggleAI={() => setDock((d) => ({ open: !(d.open && d.tab === 'ai'), tab: 'ai' }))}
          onSettings={() => go('settings', 'security')} />
        <NavRail route={route} go={go} hasCase={!!caseName} />
        <main id="main" tabIndex={-1} className="main">
          {route === 'cases' && <CasesPage cases={cases} {...casesState} onOpen={openCase} onNew={() => setNewCase({ name: '' })}
            onRetry={loadCases} utc={prefs.utc} />}
          {route === 'investigate' && (
            <div className="investigate">
              <div className="view-switch" role="tablist" aria-label={t('graph.view')}>
                <button type="button" role="tab" aria-selected={view === 'graph'} className={view === 'graph' ? 'on' : ''} onClick={() => setView('graph')}>{t('graph.view')}</button>
                <button type="button" role="tab" aria-selected={view === 'table'} className={view === 'table' ? 'on' : ''} onClick={() => setView('table')}>{t('table.view')}</button>
                {caseInfo && <span className="muted small case-line"><span className="mono">{caseInfo.name}</span> · {visible(middle(caseInfo.description, 60))}</span>}
              </div>
              {view === 'graph'
                ? <GraphView graph={graph} selected={selected} onSelect={selectEntity}
                  onOpenInspector={(id) => { setSelected(id); setDock({ open: true, tab: 'inspector' }); }}
                  onPivot={(id) => setPivotFor(id)} reduceMotion={prefs.reduceMotion} streaming={run && !run.done} apiRef={graphApi} />
                : <TableView graph={graph} selected={selected} onSelect={selectEntity} utc={prefs.utc} />}
              <ResultsSheet results={results} onSelect={selectEntity} />
              {run && !run.done && results.length === 0 && <p className="muted waiting">{t('run.waiting')}</p>}
            </div>
          )}
          {route === 'evidence' && <EvidencePage caseName={caseName} version={dataVersion} focusSha={evidenceFocus}
            onSelectEntity={(id) => { selectEntity(id); go('investigate'); }} onOpenExternal={setExtUrl} utc={prefs.utc} />}
          {route === 'timeline' && <TimelinePage caseName={caseName} version={dataVersion} utc={prefs.utc} />}
          {route === 'reports' && <ReportsPage caseName={caseName} utc={prefs.utc} />}
          {route === 'settings' && <SettingsPage section={loc.sub} setSection={(s) => go('settings', s)} system={system}
            systemError={systemError} refreshSystem={loadSystem} caseInfo={caseInfo}
            onCaseSaved={(info) => { setCaseInfo(info); loadCases(); }} prefs={prefs} setPrefs={setPrefs} ceiling={ceiling}
            setCeiling={(l) => setPrefs({ ceilings: { ...prefs.ceilings, [caseName]: l } })} running={!!(run && !run.done)}
            version={version} utc={prefs.utc} />}
        </main>
        {dock.open && (
          <aside className="dock" aria-label={dock.tab === 'ai' ? t('ai.title') : t('insp.title')}>
            <div className="dock-tabs" role="tablist">
              <button type="button" role="tab" aria-selected={dock.tab === 'inspector'} className={dock.tab === 'inspector' ? 'on' : ''}
                onClick={() => setDock({ open: true, tab: 'inspector' })} aria-keyshortcuts="Control+I">{t('insp.title')}</button>
              <button type="button" role="tab" aria-selected={dock.tab === 'ai'} className={dock.tab === 'ai' ? 'on' : ''}
                onClick={() => setDock({ open: true, tab: 'ai' })} aria-keyshortcuts="Control+J">
                {t('ai.title')}{pendingCount > 0 && <span className="count-badge">⚑ {pendingCount}</span>}</button>
              <span className="spacer" />
              <button type="button" className="btn ghost icon-btn" aria-label={t('common.close')} onClick={() => setDock((d) => ({ ...d, open: false }))}>×</button>
            </div>
            <div className="dock-body" hidden={dock.tab !== 'inspector'}>
              <Inspector caseName={caseName} entityId={selected} version={dataVersion} onSelect={selectEntity}
                onPivot={(id) => setPivotFor(id)} onOpenExternal={setExtUrl}
                onShowEvidence={(sha) => { setEvidenceFocus(sha); go('evidence'); }} utc={prefs.utc} />
            </div>
            <div className="dock-body" hidden={dock.tab !== 'ai'}>
              <AIPanel caseInfo={caseInfo} onOpenExternal={setExtUrl} onOpenSettings={() => go('settings', 'ai')}
                approvals={approvals} approvalsError={approvalsError} receipts={receipts} netMode={netMode}
                onResolve={resolveApproval} reduceMotion={prefs.reduceMotion} utc={prefs.utc} queueRef={queueRef}
                onApprovalHint={loadApprovals} composerRef={composerRef} />
            </div>
          </aside>
        )}
        <StatusBar run={run} ceiling={ceiling} netMode={netMode} utc={prefs.utc} setUtc={(v) => setPrefs({ utc: v })} onStop={stopRun} />
      </div>
      <div className="sr-only" role="status" aria-live="polite">{announce}</div>
      <Toasts toasts={toasts} dismiss={(id) => setToasts((xs) => xs.filter((x) => x.id !== id))} />
      {extUrl && <ExternalLinkDialog url={extUrl} netMode={netMode} onClose={() => setExtUrl(null)} />}
      {newCase && <NewCaseDialog initialName={newCase.name} pendingRun={newCase.pendingRun} onClose={() => setNewCase(null)}
        onCreate={async (body) => {
          await api.post('/api/cases', body);
          const pend = newCase.pendingRun;
          const files = newCase.pendingFiles;
          setNewCase(null);
          await loadCases();
          openCase(body.name);
          if (pend) startRun(body.name, pend);
          else if (files) addFiles(files, body.name);
        }} />}
      {pivotFor && caseName && <PivotDialog entityId={pivotFor} node={graph.nodes.get(pivotFor)} modules={modules} ceiling={ceiling}
        onClose={() => setPivotFor(null)} onRun={(body) => { setPivotFor(null); startRun(caseName, body, 'pivot'); }} />}
      {showKeys && <ShortcutSheet onClose={() => setShowKeys(false)} />}
    </I18nContext.Provider>
  );
}

function PivotDialog({ entityId, node, modules, ceiling, onClose, onRun }) {
  const { t } = useT();
  const type = node?.type || entityId.split(':')[0];
  const list = useMemo(() => modulesForType(modules, type), [modules, type]);
  const [checked, setChecked] = useState(() => defaultChecked(list.filter((m) => LEVEL_ORDER[m.level] <= LEVEL_ORDER[ceiling])));
  const [authorised, setAuthorised] = useState(false);
  const plan = runPlan(list, checked);
  const go = () => {
    if (!plan.n || (plan.level === 'active' && !authorised)) return;
    onRun({ entity_id: entityId, modules: plan.names, level_max: plan.level, authorised });
  };
  return (
    <Dialog title={t('pivot.title', { value: middle(node?.value || entityId, 48) })} onClose={onClose} className="wide"
      footer={<>
        <button type="button" className="btn secondary" onClick={onClose}>{t('common.cancel')}</button>
        <RunButton plan={plan} onRun={go} busy={plan.level === 'active' && !authorised} label={t('pivot.run')} />
      </>}>
      <div onKeyDown={(e) => { if (e.key === 'Enter' && e.ctrlKey) { e.preventDefault(); go(); } }}>
        <ModuleList type={type} list={list} ceiling={ceiling} checked={checked} setChecked={setChecked} />
        <ActiveAuthorisation plan={plan} authorised={authorised} setAuthorised={setAuthorised} />
      </div>
    </Dialog>
  );
}

function ShortcutSheet({ onClose }) {
  const { t } = useT();
  const rows = [['/ · Ctrl+K', 'keys.omni'], ['Ctrl+Enter', 'keys.run'], ['Esc', 'keys.esc'], ['Alt+1 … Alt+6', 'keys.pages'],
    ['Ctrl+J', 'keys.ai'], ['Ctrl+I', 'keys.insp'], ['Ctrl+Shift+A', 'keys.queue'], ['F · + · − · L · H', 'keys.graph'],
    ['P', 'keys.pivot'], ['?', 'keys.help']];
  return (
    <Dialog title={t('keys.title')} onClose={onClose} footer={<button type="button" className="btn primary" onClick={onClose}>{t('common.close')}</button>}>
      <table className="keys"><tbody>{rows.map(([k, d]) => <tr key={k}><th scope="row"><kbd>{k}</kbd></th><td>{t(d)}</td></tr>)}</tbody></table>
      <p className="muted small">{t('keys.note')}</p>
    </Dialog>
  );
}
