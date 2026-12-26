import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { addAndRun, AddFilesButton } from './components/AddFiles.jsx';
import { AIPanel } from './components/AIPanel.jsx';
import { caseLabel, CasesPage, NewCaseDialog } from './components/Cases.jsx';
import { Dialog, ExternalLinkDialog, ImportedNote, Toasts } from './components/common.jsx';
import { FindingsView, useFindings } from './components/Findings.jsx';
import { GraphView, loadDrawing, TableView } from './components/Graph.jsx';
import { MapView } from './components/Map.jsx';
import { Inspector } from './components/Inspector.jsx';
import { ActiveAuthorisation, defaultChecked, ModuleList, modulesForType, RunButton, runPlan } from './components/Modules.jsx';
import { OmniInput } from './components/Omni.jsx';
import { EvidencePage, TimelinePage } from './components/Pages.jsx';
import { RunLogView } from './components/RunLog.jsx';
import { RunResults } from './components/RunResults.jsx';
import { SettingsPage } from './components/Settings.jsx';
import { NavRail, PAGES, RunStrip, StatusBar, TopBar } from './components/Shell.jsx';
import { StartScreen } from './components/Start.jsx';
import { useWatches, WatchDialog } from './components/Watch.jsx';
import { api, onAuthLost, path, uploadFile } from './lib/api.js';
import { isOpenCheck } from './lib/findings.js';
import { I18nContext, translate, useT } from './lib/i18n.js';
import { hintKey } from './lib/input.js';
import { lazyPage } from './lib/lazy.jsx';
import { parsePlace, placeHash } from './lib/place.js';
import { altered, inputName, mergeRuns, newRun, reduceRun, runName, runNotice, totals } from './lib/run.js';
import { formatDay, middle, suggestTitle, visible } from './lib/safe.js';
import { LEVEL_ORDER } from './lib/visual.js';

// loaded when they are opened for the first time
const GuidesPage = lazyPage(() => import('./components/Guides.jsx').then((m) => m.GuidesPage));
const ToolsPage = lazyPage(() => import('./components/Tools.jsx').then((m) => m.ToolsPage));
const ReportsPage = lazyPage(() => import('./components/Report.jsx').then((m) => m.ReportsPage));

const emptyGraph = () => ({ nodes: new Map(), edges: new Map(), reset: true });
const VIEWS = [['findings', 'find.view'], ['graph', 'graph.view'], ['map', 'map.view'], ['table', 'table.view'], ['log', 'log.view']];
// narrower than this, Details lies over the page instead of beside it (styles.css)
const roomForDetails = () => window.innerWidth >= 1280;
const isTyping = (el) => el && (['input', 'textarea', 'select'].includes(el.tagName.toLowerCase()) || el.isContentEditable);

const NEEDS_CASE = ['evidence', 'timeline', 'reports'];
const ADDRESS_AFTER = 400;         // WebKit refuses more than 100 changes of the address in 30 s

export default function App() {
  const [prefs, setPrefsState] = useState({ lang: 'en', theme: 'dark', reduceMotion: false, utc: false, ceilings: {}, lastCase: null, phoneCountry: null });
  const [loc, setLoc] = useState(() => parsePlace(window.location.hash));
  const [sessionLost, setSessionLost] = useState(false);
  const [version, setVersion] = useState('');
  const [cases, setCases] = useState([]);
  const [casesState, setCasesState] = useState({ loading: true, error: null });
  const [caseName, setCaseName] = useState(loc.case);
  const [prefsRead, setPrefsRead] = useState(false);
  const [caseInfo, setCaseInfo] = useState(null);
  const [system, setSystem] = useState(null);
  const [systemError, setSystemError] = useState(false);
  const [net, setNet] = useState(null);             // the network mode: known long before the self-test ends
  const [modules, setModules] = useState([]);
  const [modulesError, setModulesError] = useState(false);
  const [approvals, setApprovals] = useState([]);
  const [approvalsError, setApprovalsError] = useState(false);
  const [receipts, setReceipts] = useState([]);
  const [graph, setGraph] = useState(emptyGraph);
  const [dataVersion, setDataVersion] = useState(0);
  const [selected, setSelected] = useState(null);
  const [view, setView] = useState('findings');
  const [dock, setDock] = useState({ open: false, tab: 'inspector' });
  const [run, setRun] = useState(null);
  const [queue, setQueue] = useState(null);          // {i, n} while several runs follow each other
  const [notice, setNotice] = useState(null);        // {kind, case, n, message, jobs}
  const [results, setResults] = useState([]);
  const [ended, setEnded] = useState(null);          // {case, runs}: the last series, shown check by check
  const [tiles, setTiles] = useState(false);         // start tiles asked for in a case that has items
  const [toasts, setToasts] = useState([]);
  const [extUrl, setExtUrl] = useState(null);
  const [newCase, setNewCase] = useState(null);      // {title, pendingRun, pendingFiles}
  const [adding, setAdding] = useState(false);
  const [pivotFor, setPivotFor] = useState(null);
  const [watchFor, setWatchFor] = useState(null);
  const [newWatch, setNewWatch] = useState(null);    // its box takes the focus: the button that opened the dialog is gone
  const [showKeys, setShowKeys] = useState(false);
  const [announce, setAnnounce] = useState('');
  const [evidenceFocus, setEvidenceFocus] = useState(loc.route === 'evidence' ? loc.item : null);
  const [guide, setGuide] = useState(null);          // {id, title, step}: the guide whose step led away from the guides page
  const [toolWord, setToolWord] = useState('');      // what a guide searches for on the tools page

  const omniRef = useRef(null);
  const fileRef = useRef(null);
  const graphApi = useRef(null);
  const positions = useRef(new Map());
  const queueRef = useRef(null);
  const composerRef = useRef(null);
  const pending = useRef({ nodes: [], edges: [], timer: null });
  const esRef = useRef(null);
  const runEnd = useRef(null);      // resolves the promise of the followed run
  const curRun = useRef(null);      // the run in `run`, readable outside of render
  const caseRef = useRef(null);     // the case on screen
  const series = useRef(0);         // a newer series of runs takes over the queue and the result message
  const starting = useRef(false);
  const stopAll = useRef(false);
  const dockBody = useRef(null);
  const pageBody = useRef(null);
  const back = useRef(loc.case ? loc : null);          // the view and item to open again once their case is read
  const address = useRef(window.location.hash);       // as this page knows it
  const announceAt = useRef(0);
  const announceAcc = useRef({ n: 0, errors: 0 });

  const t = useCallback((k, p) => translate(prefs.lang, k, p), [prefs.lang]);
  const i18n = useMemo(() => ({ lang: prefs.lang, t }), [prefs.lang, t]);
  const ceiling = (caseName && prefs.ceilings[caseName]) || 'passive';
  const netMode = net?.mode || (net || systemError ? 'unknown' : 'loading');
  const status = securityStatus(system, systemError);
  const live = !!run && !run.done;
  const inspecting = loc.route === 'investigate' && !!caseName && !!selected;
  const dockOpen = dock.open && (dock.tab === 'ai' || inspecting);
  const findings = useFindings(caseName, dataVersion);
  const watches = useWatches(caseName, dataVersion);
  useEffect(() => {
    const box = newWatch && document.getElementById(`watch-${newWatch}`);
    if (box) { box.focus(); setNewWatch(null); }
  }, [newWatch, watches.list]);
  const pendingCount = approvals.filter((a) => a.status === 'pending').length;

  /** `topic`: the newer message about the same thing takes the place of the older one. */
  const toast = useCallback((text, kind = 'info', topic = '') => {
    const id = Math.random().toString(36).slice(2);
    setToasts((xs) => [...xs.filter((x) => !topic || x.topic !== topic).slice(-2), { id, text, kind, topic }]);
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
    const onHash = () => {
      address.current = window.location.hash;
      const p = parsePlace(address.current);
      setLoc(p);
      if (p.case && p.case !== caseRef.current) { back.current = p; setCaseName(p.case); return; }
      if (p.view) setView(p.view);
      if (p.route === 'evidence') { if (p.item) setEvidenceFocus(p.item); } else if (p.item) { setSelected(p.item); setDock({ open: true, tab: 'inspector' }); }
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);
  useEffect(() => {
    document.documentElement.lang = prefs.lang;
    document.documentElement.classList.toggle('reduce-motion', !!prefs.reduceMotion);
    document.documentElement.classList.toggle('light', prefs.theme === 'light');
  }, [prefs.lang, prefs.reduceMotion, prefs.theme]);

  const loadCases = useCallback(async () => {
    try {
      setCases(await api.get('/api/cases'));
      setCasesState({ loading: false, error: null });
    } catch (e) {
      setCasesState({ loading: false, error: e.message });
    }
  }, []);
  const loadSystem = useCallback(async (refresh = false) => {
    api.get('/api/system/net').then(setNet).catch(() => {});       // by itself: it does not wait for the self-test
    try {
      const s = await api.get(`/api/system${refresh ? '?refresh=true' : ''}`);
      setSystem(s);
      if (s.net) setNet(s.net);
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
    api.get('/api/prefs').then((p) => { setPrefsState((cur) => ({ ...cur, ...p })); if (p.lastCase && !loc.case) setCaseName(p.lastCase); }).catch(() => {}).finally(() => setPrefsRead(true));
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
      const edges = new Map(g.edges.map(({ data: d }) => [d.id, { id: d.id, src: d.source, dst: d.target, kind: d.kind, role: d.role }]));
      if (caseRef.current !== name) return;
      setGraph({ nodes, edges, reset });
      const item = back.current?.case === name && back.current.route !== 'evidence' && back.current.item;
      if (reset) back.current = null;
      if (reset && item && nodes.has(item)) { setSelected(item); setDock({ open: true, tab: 'inspector' }); }
    } catch {
      if (caseRef.current !== name) return;
      back.current = null;
      setGraph(emptyGraph());
    }
  }, []);

  useEffect(() => {
    caseRef.current = caseName;
    positions.current = new Map();
    pending.current.nodes = [];
    pending.current.edges = [];
    setSelected(null);
    setView((back.current?.case === caseName && back.current.view) || 'findings');
    setTiles(false);
    if (curRun.current?.case !== caseName) setResults([]);
    setCaseInfo(null);
    setGraph(emptyGraph());
    if (!caseName) { back.current = null; return; }
    api.get(path.case(caseName)).then((info) => { if (caseRef.current === caseName) setCaseInfo(info); })
      .catch(() => { if (caseRef.current === caseName) setCaseName(null); });
    loadGraph(caseName, true);
  }, [caseName, loadGraph]);
  useEffect(() => {          // the graph is likely to be next: its drawing library is read while the first page is looked at
    if (!caseName) return undefined;
    const id = setTimeout(() => loadDrawing().catch(() => {}), 1500);
    return () => clearTimeout(id);
  }, [caseName]);
  useEffect(() => { if (dockBody.current) dockBody.current.scrollTop = 0; }, [selected]);

  const go = useCallback((route, sub = '') => { window.location.hash = placeHash({ route, sub, case: caseRef.current }); }, []);
  /** `stay`: do not leave the page, for example a guide that needed a case. */
  const openCase = useCallback((name, stay = false) => {
    caseRef.current = name;            // the address is written before the next render
    setCaseName(name);
    setPrefs({ lastCase: name });
    if (!name || stay) return;
    go('investigate');
    // the button that was pressed is gone with its page: the keyboard goes on in the case
    setTimeout(() => { if (document.activeElement === document.body) document.getElementById('main')?.focus(); }, 50);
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

  /** Follow a run to its end; resolves to its last state, or null when it could not be followed. */
  const followRun = useCallback((name, runId) => new Promise((resolve) => {
    esRef.current?.close();
    runEnd.current?.(null);      // another run takes the view
    runEnd.current = resolve;
    const here = () => caseRef.current === name;
    const update = (r) => { curRun.current = r; setRun(r); };
    update(newRun(name, runId));
    setResults([]);
    setAnnounce('');
    announceAcc.current = { n: 0, errors: 0 };
    announceAt.current = Date.now();
    const es = new EventSource(path.runEvents(name, runId));
    esRef.current = es;
    es.addEventListener('run', (m) => {
      let ev;
      try { ev = JSON.parse(m.data); } catch { return; }
      const d = ev.data || {};
      update(reduceRun(curRun.current, ev));
      if (ev.kind === 'module_error') announceAcc.current.errors += 1;
      if (ev.kind === 'entity') announceAcc.current.n += 1;
      if (here()) {
        if (ev.kind === 'entity') pending.current.nodes.push(d);
        if (ev.kind === 'relation') pending.current.edges.push({ id: d.id, src: d.src, dst: d.dst, kind: d.kind, role: d.attrs?.role });
        if (!pending.current.timer) pending.current.timer = setTimeout(flush, 300);
        if (['entity', 'module_error', 'module_finished', 'log'].includes(ev.kind)) {
          const key = m.lastEventId;
          setResults((rs) => [{ key, kind: ev.kind, module: ev.module, data: d, fresh: true }, ...rs].slice(0, 500));
          setTimeout(() => setResults((rs) => rs.map((r) => (r.key === key ? { ...r, fresh: false } : r))), 2000);
        }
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
      const last = { ...curRun.current, status: s.status || curRun.current.status, done: true };
      update(last);
      if (here()) {
        flush();
        loadGraph(name, false);
        setDataVersion((v) => v + 1);
        api.get(path.case(name)).then((info) => { if (here()) setCaseInfo(info); }).catch(() => {});
      }
      loadCases();
      resolve(last);
    });
    es.onerror = () => {
      if (es.readyState !== EventSource.CLOSED) return;
      update({ ...curRun.current, done: true });
      resolve(null);
    };
  }), [flush, loadGraph, loadCases, prefs.lang]);
  useEffect(() => () => esRef.current?.close(), []);

  /** One job {body, kind: runs|pivot}: start it and follow it. */
  const startOne = useCallback(async (name, job) => {
    starting.current = true;
    try {
      const r = await api.post(`/api/cases/${encodeURIComponent(name)}/${job.kind}`, job.body);
      const ended = followRun(name, r.run_id);
      starting.current = false;
      return await ended;
    } catch (e) {
      const msg = e.code === 'bad_value' ? translate(prefs.lang, hintKey(job.body.type)) : e.message;
      toast(translate(prefs.lang, 'run.failed', { msg }), 'error', 'run');
      return null;
    } finally {
      starting.current = false;
    }
  }, [followRun, toast, prefs.lang]);

  /** One message for everything that ended: a banner that stays, or a short toast. */
  const report = useCallback((name, done) => {
    if (!done.length) return;
    const all = mergeRuns(done.map((x) => x.run));
    const kind = runNotice(all);
    const n = totals(done.map((x) => x.run));
    const broken = done.some((x) => altered(x.run));
    const checked = (!kind || kind === 'offline_partly') && all.status !== 'cancelled' && done[0].run.watch;
    if (checked) {                      // a repeated check: what counts is what is different
      const { changes: c, first, missed, waiting } = checked;
      const key = c ? 'watch.done' : missed >= all.modules_total || waiting ? '' : first ? 'watch.doneFirst' : missed ? 'watch.donePart' : 'watch.doneNone';
      const say = [key && translate(prefs.lang, key, { n: c }), missed && translate(prefs.lang, 'watch.doneMissed', { n: missed }),
        waiting && translate(prefs.lang, 'watch.doneWaiting', { n: waiting })].filter(Boolean).join(' ');
      setAnnounce(say);
      toast(say, missed || waiting ? 'warn' : c ? 'ok' : 'info', 'run');
      return;
    }
    setEnded({ case: name, runs: done.map((x) => x.run) });
    setAnnounce(translate(prefs.lang, 'run.announceEnd', n));       // the last word: live counts lag behind
    if (kind) {
      const again = done.filter((x) => x.job && x.run.codes.offline).map((x) => x.job);
      setNotice({ kind, case: name, n: all.codes.offline || 0, message: all.message || '', jobs: again,
        input: runName(all) });
      return;
    }
    // nothing new, for example only ready-made search links: show the item itself, they are there
    if (!n.f && !n.e && all.status !== 'cancelled' && caseRef.current === name && roomForDetails() && done[0].run.entity?.id) {
      setSelected(done[0].run.entity.id);
      setDock((d) => (d.open && d.tab === 'ai' ? d : { open: true, tab: 'inspector' }));
    }
    if (all.status === 'cancelled') toast(translate(prefs.lang, 'run.cancelled', n), 'info', 'run');
    else toast([translate(prefs.lang, n.e ? 'run.finished' : 'run.finishedOk', n), broken && translate(prefs.lang, 'note.c2pa_altered')].filter(Boolean).join(' · '), n.e || broken ? 'warn' : n.f ? 'ok' : 'info', 'run');
  }, [toast, prefs.lang]);

  /** Runs `work(one)`; `one(job, i, n)` starts a job of this series. One message at the end. */
  const runSeries = useCallback(async (name, work, stay = false) => {
    const id = ++series.current;
    const done = [];
    stopAll.current = false;
    setNotice(null);
    setEnded(null);
    if (!stay) { setTiles(false); go('investigate'); }
    const one = async (job, i, n) => {
      if (id !== series.current) return null;
      setQueue({ i, n });
      const r = await startOne(name, job);
      if (r) done.push({ job, run: r });
      return r;
    };
    try {
      return await work(one);
    } finally {
      if (id === series.current) { setQueue(null); report(name, done); }
    }
  }, [go, report, startOne]);

  const startRuns = useCallback((name, jobs) => runSeries(name, async (one) => {
    for (let i = 0; i < jobs.length; i += 1) {
      if (!(await one(jobs[i], i + 1, jobs.length)) || stopAll.current) return;
    }
  }), [runSeries]);
  const runWatch = useCallback((name, w) => runSeries(name, (one) => one({ kind: `watches/${encodeURIComponent(w.id)}/run`, body: {} }, 1, 1), true), [runSeries]);
  const startRun = useCallback((name, body, kind = 'runs') => startRuns(name, [{ body, kind }]), [startRuns]);

  // a run that was started before this window was opened (or in the CLI of this server) is shown again
  useEffect(() => {
    if (!caseName) return;
    api.get(path.runs(caseName)).then(({ live: runs }) => {
      const r = (runs || []).find((x) => !x.done);
      if (!r || starting.current || (curRun.current && !curRun.current.done) || caseRef.current !== caseName) return;
      const id = ++series.current;
      setQueue(null);
      followRun(caseName, r.run_id).then((last) => { if (last && id === series.current) report(caseName, [{ run: last }]); });
    }).catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [caseName]);

  const onOmniRun = useCallback(({ input, type, options, modules: mods, level, authorised }) => {
    const body = { input, modules: mods, level_max: level, authorised, ...(type ? { type } : {}), ...(options ? { options } : {}) };
    if (!caseName) { setNewCase({ title: suggestTitle(inputName(input)), pendingRun: body }); return; }
    setView('findings');               // where the result of the checks is
    startRun(caseName, body);
  }, [caseName, startRun]);

  const addFiles = useCallback(async (files, name = caseName) => {
    if (!name) { setNewCase({ title: files.length === 1 ? suggestTitle(files[0].name) : '', pendingFiles: files }); return; }
    setAdding(true);
    try {
      const failed = await runSeries(name, (one) => addAndRun(files, {
        upload: async (f) => {
          const added = await uploadFile(name, f);
          if (added.renamed) toast(translate(prefs.lang, 'files.renamed'), 'warn');
          return added;
        },
        run: async (input, i, n) => { setAdding(false); return !!(await one({ kind: 'runs', body: { input, level_max: 'passive' } }, i, n)); },
        stopped: () => stopAll.current,
      }));
      if (failed.length) {
        const names = failed.map((f) => visible(middle(f.name, 40)) + (f.reason ? ` (${visible(f.reason)})` : '')).join(', ');
        toast(translate(prefs.lang, 'files.notAnalysed', { names }), 'error');
      }
    } finally {
      setAdding(false);
    }
  }, [caseName, runSeries, toast, prefs.lang]);

  const cancelRun = useCallback(() => {
    if (run && !run.done) api.post(`/api/cases/${encodeURIComponent(run.case)}/runs/${encodeURIComponent(run.run_id)}/cancel`).catch(() => {});
  }, [run]);
  const stopRun = useCallback(() => { stopAll.current = true; cancelRun(); }, [cancelRun]);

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
      if (e.altKey && /^[1-9]$/.test(e.key)) { e.preventDefault(); go(PAGES[Number(e.key) - 1][0]); return; }
      if (e.ctrlKey && e.shiftKey && (e.key === 'A' || e.key === 'a')) { e.preventDefault(); focusQueue(); return; }
      if (e.ctrlKey && (e.key === 'j' || e.key === 'J')) { e.preventDefault(); setDock((d) => ({ open: !(d.open && d.tab === 'ai'), tab: 'ai' })); return; }
      if (e.ctrlKey && (e.key === 'i' || e.key === 'I')) { e.preventDefault(); setDock((d) => ({ open: !(d.open && d.tab === 'inspector'), tab: 'inspector' })); return; }
      if (e.ctrlKey && e.key === 'f' && loc.route === 'investigate') {
        const find = document.getElementById(`${view}-find`);
        if (find) { e.preventDefault(); find.focus(); }
        return;
      }
      if (typing || e.ctrlKey || e.altKey || e.metaKey || document.querySelector('.scrim')) return;
      if (e.key === 'Escape' && loc.route === 'investigate') { setSelected(null); return; }
      if (e.key === '?') { setShowKeys(true); return; }
      if (loc.route !== 'investigate') return;
      if ((e.key === 'p' || e.key === 'P') && selected) { setPivotFor(selected); return; }
      if (view !== 'graph') return;
      const g = graphApi.current;
      if (!g) return;
      if (e.key === 'f' || e.key === 'F') g.fit();
      else if (e.key === '+' || e.key === '=') g.zoom(1.25);
      else if (e.key === '-') g.zoom(0.8);
      else if (e.key === 'l' || e.key === 'L') g.relayout();
      else if (e.key === 'h' || e.key === 'H') g.hideSelected();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [go, focusQueue, loc.route, view, selected]);

  const selectEntity = useCallback((id) => {
    setSelected(id);
    if (id) setDock((d) => (d.open && d.tab === 'ai' ? d : { open: true, tab: 'inspector' }));
  }, []);

  const retryCheck = (f) => startRun(caseName, { entity_id: f.entity_id, modules: [f.params?.module || f.module], level_max: 'passive' }, 'pivot');
  const closeNotice = () => setNotice(null);
  const chooseType = () => { omniRef.current?.fill(notice?.input || '', true); closeNotice(); };

  const news = watches.list.reduce((n, w) => n + (w.unseen || 0), 0);
  const asked = loc.route || (casesState.loading || casesState.error || cases.length ? 'cases' : 'start');
  const route = caseName ? asked : NEEDS_CASE.includes(asked) ? 'cases' : asked === 'investigate' ? 'start' : asked;

  // the address always says where we are, so that the shell can come back here (contract G4)
  const item = route === 'evidence' ? evidenceFocus : route === 'investigate' ? selected : null;
  useEffect(() => {
    if (!prefsRead || back.current) return undefined;            // still going to the place of the address
    const id = setTimeout(() => {
      if (window.location.hash !== address.current) return;      // on the way to another page
      const next = placeHash({ route, sub: loc.sub, case: caseName, view: route === 'investigate' ? view : null, item });
      if (next === address.current) return;
      try {
        window.history.replaceState(null, '', next);
        address.current = window.location.hash;
      } catch { /* too many changes: the next one writes it */ }
    }, ADDRESS_AFTER);
    return () => clearTimeout(id);
  }, [prefsRead, route, loc.sub, caseName, view, item, graph]);

  useEffect(() => { if (pageBody.current) pageBody.current.scrollTop = 0; }, [route, loc.sub]);

  /** The place a step of a guide points to. Nothing starts there by itself. */
  const guideAction = (g, action, step) => {
    if (action.kind === 'add_file') fileRef.current?.click();
    else if (action.kind === 'run') omniRef.current?.choose([action.type], action.modules);
    else if (action.kind === 'tools') { setToolWord(action.q || ''); go('tools', action.group); }
    else if (action.kind === 'findings') { setView('findings'); setTiles(false); go('investigate'); }
    else if (action.kind === 'report') go('reports');
    setGuide({ id: g.id, title: g.title, step });
  };
  /** From a picture to the languages it is read in. */
  const ocrLangs = () => {
    go('settings', 'case');
    setTimeout(() => { const box = document.getElementById('ocr-langs'); const page = pageBody.current;
      if (!box || !page) return;
      page.scrollTop += box.getBoundingClientRect().top - page.getBoundingClientRect().top - page.clientHeight / 3;        // only this box: scrollIntoView moves the whole window too
      box.focus({ preventScroll: true }); }, 100);
  };
  const changed = () => { loadGraph(caseName, false); setDataVersion((v) => v + 1); };

  // ------------------------------------------------------------------ render
  if (sessionLost) {
    return (
      <I18nContext.Provider value={i18n}>
        <main className="session-lost"><h1>{t('err.session')}</h1><p className="muted">{t('err.sessionHint')}</p></main>
      </I18nContext.Provider>
    );
  }
  const hasPlaces = [...graph.nodes.values()].some((n) => n.type === 'geo');
  const openChecks = (findings.list || []).filter(isOpenCheck).length;
  const emptyCase = caseInfo?.counts?.entities === 0 && !graph.nodes.size && findings.list?.length === 0 && !live;
  const caseTitleNow = caseInfo ? caseLabel(caseInfo, cases, t) : '';
  const start = <StartScreen onGuide={(id) => go('guides', id)} onChoose={(types) => omniRef.current?.choose(types)} onPickFile={() => fileRef.current?.click()} busy={adding} />;

  return (
    <I18nContext.Provider value={i18n}>
      <a href="#main" className="skip-link" onClick={(e) => { e.preventDefault(); document.getElementById('main')?.focus(); }}>{t('skip')}</a>
      <div className={`app ${dockOpen ? 'dock-open' : ''}`}>
        <TopBar cases={cases} caseName={caseName} onCase={openCase} onNewCase={() => setNewCase({ title: '' })}
          omni={<OmniInput ref={omniRef} modules={modules} modulesError={modulesError} reloadModules={loadModules}
            ceiling={ceiling} onRun={onOmniRun} onOpenExternal={setExtUrl}
            hasCase={!!caseName} onCaseSettings={() => { go('settings', 'case'); setTimeout(() => document.querySelector('input[name="ceiling"]:checked')?.focus(), 100); }} onNewCase={() => setNewCase({ title: '', stay: true })}
            phoneCountry={prefs.phoneCountry} onPhoneCountry={(c) => setPrefs({ phoneCountry: c })} />}
          addFiles={<AddFilesButton pickRef={fileRef} onFiles={(files) => addFiles(files)} busy={adding} disabled={live} />}
          netMode={netMode} status={status} pending={pendingCount} onApprovals={focusQueue}
          aiOpen={dockOpen && dock.tab === 'ai'} onToggleAI={() => setDock((d) => ({ open: !(d.open && d.tab === 'ai'), tab: 'ai' }))}
          onSettings={(s) => go('settings', s)} />
        <NavRail route={route} go={go} hasCase={!!caseName} news={news} />
        <main id="main" tabIndex={-1} className="main">
          <RunStrip run={run} queue={queue} modules={modules} onSkip={cancelRun} onStop={stopRun} />
          {notice && notice.case === caseName && <RunNotice notice={notice} busy={live} onClose={closeNotice} onChooseType={chooseType}
            onRetry={() => startRuns(notice.case, notice.jobs)} onNetwork={() => go('settings', 'network')} />}
          {guide && route !== 'guides' && (
            <div className="guide-line"><span className="guide-line-title">{t('guide.following', { title: guide.title })}</span>
              <button type="button" className="btn secondary small" onClick={() => go('guides', guide.id)}>{t('guide.back')}</button>
              <button type="button" className="btn ghost icon-btn" aria-label={t('guide.leave')} onClick={() => setGuide(null)}>×</button></div>
          )}
          <div className="main-scroll" ref={pageBody}>
          {route === 'cases' && <CasesPage cases={cases} {...casesState} onOpen={openCase} onNew={() => setNewCase({ title: '' })}
            onImported={async ({ name, imported, before }) => {
              await loadCases();
              openCase(name);
              const lost = Number(imported?.missing_evidence) || 0;
              toast([t('imp.done'), lost > 0 && t('imported.missing', { n: lost }),
                before?.length > 0 && t('imported.again', { names: before.slice(0, 3).map((x) => middle(x, 40)).join(', ') })].filter(Boolean).join(' '),
              lost || before?.length ? 'warn' : 'ok', 'import');
            }} onRetry={loadCases} utc={prefs.utc} />}
          {route === 'start' && prefsRead && <StartScreen onGuide={(id) => go('guides', id)} onChoose={(types) => omniRef.current?.choose(types)}
            onPickFile={() => fileRef.current?.click()} busy={adding}
            saves={!caseName ? t('start.savesNew') : caseInfo ? t('start.saves', { title: middle(caseTitleNow, 60) }) : ''} />}
          {route === 'guides' && <GuidesPage id={loc.sub} backTo={guide?.id === loc.sub ? guide.step : null} caseName={caseName} caseTitle={caseTitleNow} nodes={graph.nodes} selected={selected}
            onOpen={(id) => go('guides', id)} onAction={guideAction} onNoted={changed} toast={toast}
            onNewCase={(title) => setNewCase({ title: suggestTitle(title), stay: true })} />}
          {route === 'tools' && <ToolsPage group={loc.sub} onGroup={(sub) => setLoc((l) => ({ ...l, sub }))} word={toolWord} onWord={setToolWord}
            modules={modules} modulesError={modulesError} ceiling={ceiling} caseName={caseName} caseTitle={caseTitleNow}
            onRun={(types, mods) => omniRef.current?.choose(types, mods)} onPickFile={() => fileRef.current?.click()} busy={adding || live}
            onOpenExternal={setExtUrl} onNewCase={() => setNewCase({ title: '', stay: true })} onAdded={changed} toast={toast} />}
          {route === 'investigate' && caseName && (
            <div className="investigate">
              <div className="view-switch" role="tablist" aria-label={t('nav.investigate')}>
                {VIEWS.map(([v, key]) => (
                  <button key={v} type="button" role="tab" aria-selected={view === v && !tiles} className={view === v && !tiles ? 'on' : ''}
                    onClick={() => { setView(v); setTiles(false); }}>
                    {t(key)}{v === 'findings' && openChecks > 0 && <span className="count-badge">{openChecks}</span>}</button>
                ))}
                {!emptyCase && <button type="button" className={`btn ghost small more-tiles ${tiles ? 'on' : ''}`} aria-pressed={tiles} onClick={() => setTiles((x) => !x)}>
                  <span aria-hidden="true">＋</span> {t('start.more')}</button>}
                {caseInfo && <span className="muted small case-line">{middle(caseLabel(caseInfo, cases, t), 60)}{caseInfo.imported && ` · ${t('imported.short', { date: formatDay(caseInfo.imported.at, prefs.utc) })}`}</span>}
              </div>
              {(tiles || (view === 'findings' && emptyCase)) && <div className="start-scroll">{start}</div>}
              {!tiles && view === 'findings' && !emptyCase && <FindingsView findings={findings} graph={graph} modules={modules} onSelect={selectEntity} onRetry={retryCheck}
                onInvestigate={(value) => omniRef.current?.fill(value)} busy={live}
                top={<>{(findings.list || []).some((f) => f.status !== 'open') && <ImportedNote imported={caseInfo?.imported} utc={prefs.utc} />}
                  {!live && ended?.case === caseName && <RunResults runs={ended.runs} modules={modules} onSelect={selectEntity} onClose={() => setEnded(null)} onOcrLangs={ocrLangs} />}</>} />}
              {!tiles && view === 'graph' && <GraphView graph={graph} selected={selected} onSelect={selectEntity}
                onOpenInspector={(id) => { setSelected(id); setDock({ open: true, tab: 'inspector' }); }}
                onPivot={(id) => setPivotFor(id)} reduceMotion={prefs.reduceMotion} apiRef={graphApi} positions={positions.current} gone={watches.gone} />}
              {!tiles && view === 'map' && <MapView graph={graph} selected={selected} onSelect={selectEntity} />}
              {!tiles && view === 'table' && <TableView graph={graph} selected={selected} onSelect={selectEntity} modules={modules} utc={prefs.utc} gone={watches.gone} />}
              {!tiles && view === 'log' && <RunLogView results={run?.case === caseName ? results : []} onSelect={selectEntity} caseName={caseName}
                version={dataVersion} modules={modules} utc={prefs.utc} imported={caseInfo?.imported} />}
            </div>
          )}
          {route === 'evidence' && <EvidencePage caseName={caseName} version={dataVersion} modules={modules} focusSha={evidenceFocus} onFocus={setEvidenceFocus}
            onSelectEntity={(id) => { selectEntity(id); go('investigate'); }} onOpenExternal={setExtUrl} utc={prefs.utc} imported={caseInfo?.imported} />}
          {route === 'timeline' && <TimelinePage caseName={caseName} imported={caseInfo?.imported} version={dataVersion} modules={modules} utc={prefs.utc}
            tab={loc.sub} setTab={(tab) => go('timeline', tab)} graph={graph} watches={watches} busy={live} onRun={(w) => runWatch(caseName, w)} onSeen={watches.reload}
            onSelect={(id) => { selectEntity(id); go('investigate'); }} onSettings={() => go('settings', 'watch')} />}
          {route === 'reports' && <ReportsPage key={caseName} caseName={caseName} caseTitle={caseTitleNow} findings={findings.list}
            onKept={(saved) => toast(t(saved ? 'rep.draft.saved' : 'rep.draft.kept'), saved ? 'ok' : 'error', 'draft')}
            onFindings={() => { setView('findings'); setTiles(false); go('investigate'); }} imported={caseInfo?.imported} hasPlaces={hasPlaces} utc={prefs.utc} />}
          {route === 'settings' && <SettingsPage section={loc.sub} setSection={(s) => go('settings', s)} system={system} net={net}
            systemError={systemError} refreshSystem={loadSystem} caseInfo={caseInfo}
            onCaseSaved={(info) => { setCaseInfo(info); loadCases(); }} prefs={prefs} setPrefs={setPrefs} ceiling={ceiling}
            setCeiling={(l) => setPrefs({ ceilings: { ...prefs.ceilings, [caseName]: l } })} running={live}
            version={version} utc={prefs.utc} />}
          </div>
        </main>
        {dockOpen && (
          <aside className="dock" aria-label={dock.tab === 'ai' ? t('ai.title') : t('insp.title')}>
            <div className="dock-tabs" role="tablist">
              {inspecting && <button type="button" role="tab" aria-selected={dock.tab === 'inspector'} className={dock.tab === 'inspector' ? 'on' : ''}
                onClick={() => setDock({ open: true, tab: 'inspector' })} aria-keyshortcuts="Control+I">{t('insp.title')}</button>}
              <button type="button" role="tab" aria-selected={dock.tab === 'ai'} className={dock.tab === 'ai' ? 'on' : ''}
                onClick={() => setDock({ open: true, tab: 'ai' })} aria-keyshortcuts="Control+J">
                {t('ai.title')}{pendingCount > 0 && <span className="count-badge">⚑ {pendingCount}</span>}</button>
              <span className="spacer" />
              <button type="button" className="btn ghost icon-btn" aria-label={t('common.close')} onClick={() => { if (dock.tab === 'inspector') setSelected(null); setDock((d) => ({ ...d, open: false })); }}>×</button>
            </div>
            <div className="dock-body" ref={dockBody} hidden={dock.tab !== 'inspector'}>
              <Inspector caseName={caseName} entityId={selected} version={dataVersion} modules={modules} onSelect={selectEntity}
                onRun={(body) => startRun(caseName, body)} busy={live} phoneCountry={prefs.phoneCountry}
                onPhoneCountry={(c) => setPrefs({ phoneCountry: c })} onPivot={(id) => setPivotFor(id)} onOpenExternal={setExtUrl}
                watches={watches} onWatch={setWatchFor} onWatchRun={(w) => runWatch(caseName, w)} onShowChanges={() => go('timeline', 'changes')}
                onOcrLangs={ocrLangs} onShowEvidence={(sha) => { setEvidenceFocus(sha); go('evidence'); }} utc={prefs.utc} />
            </div>
            <div className="dock-body" hidden={dock.tab !== 'ai'}>
              <AIPanel caseInfo={caseInfo} onOpenExternal={setExtUrl} onOpenSettings={() => go('settings', 'ai')}
                approvals={approvals} approvalsError={approvalsError} receipts={receipts} netMode={netMode}
                onResolve={resolveApproval} reduceMotion={prefs.reduceMotion} utc={prefs.utc} queueRef={queueRef}
                onApprovalHint={loadApprovals} composerRef={composerRef} active={dock.tab === 'ai'} />
            </div>
          </aside>
        )}
        <StatusBar run={run} ceiling={ceiling} netMode={netMode} utc={prefs.utc} setUtc={(v) => setPrefs({ utc: v })} />
      </div>
      <div className="sr-only" role="status" aria-live="polite">{announce}</div>
      <Toasts toasts={toasts} dismiss={(id) => setToasts((xs) => xs.filter((x) => x.id !== id))} />
      {extUrl && <ExternalLinkDialog url={extUrl} netMode={netMode} onClose={() => setExtUrl(null)} />}
      {newCase && <NewCaseDialog initialTitle={newCase.title} pendingRun={newCase.pendingRun} onClose={() => setNewCase(null)}
        onCreate={async (body) => {
          const { name } = await api.post('/api/cases', body);
          const pend = newCase.pendingRun;
          const files = newCase.pendingFiles;
          setNewCase(null);
          await loadCases();
          openCase(name, newCase.stay);
          if (pend) startRun(name, pend);
          else if (files) addFiles(files, name);
        }} />}
      {pivotFor && caseName && <PivotDialog entityId={pivotFor} node={graph.nodes.get(pivotFor)} modules={modules} ceiling={ceiling}
        onClose={() => setPivotFor(null)} onRun={(body) => { setPivotFor(null); startRun(caseName, body, 'pivot'); }} />}
      {watchFor && caseName && <WatchDialog caseName={caseName} entityId={watchFor} modules={modules} busy={live} onClose={() => setWatchFor(null)}
        onAdded={(w, autoFailed) => {
          setWatchFor(null);
          setNewWatch(w.id);
          watches.reload();
          if (autoFailed) toast(t('auto.failed'), 'error');
          if (live) toast(t('watch.firstLater'), 'info', 'run'); else runWatch(caseName, w);
        }} />}
      {showKeys && <ShortcutSheet onClose={() => setShowKeys(false)} />}
    </I18nContext.Provider>
  );
}

/** Network checks never finish instantly, so the badge has a loading state of its own. */
function securityStatus(system, failed) {
  if (failed) return { state: 'unknown', n: 0 };
  if (!system) return { state: 'loading', n: 0 };
  const state = system.doctor?.overall || 'unknown';
  const count = (s) => (system.doctor?.checks || []).filter((c) => c.state === s).length;
  return { state, n: count(state === 'problem' ? 'problem' : 'attention') };
}

/** The one banner about a run that did not do what was asked (contract C1, C4). */
function RunNotice({ notice, busy, onClose, onChooseType, onRetry, onNetwork }) {
  const { t } = useT();
  const text = { nothing_to_run: 'run.noModules', offline: 'run.offline', offline_partly: 'run.offlinePartly', failed: 'run.crashed' }[notice.kind];
  const offline = notice.kind.startsWith('offline');
  return (
    <div className={`banner run-notice ${notice.kind === 'failed' ? 'danger' : 'warn'}`} role="alert">
      <span>{t(text, { n: notice.n, msg: visible(notice.message) })}</span>
      <span className="spacer" />
      {notice.kind === 'nothing_to_run' && <button type="button" className="btn secondary small" onClick={onChooseType}>{t('run.chooseType')}</button>}
      {offline && notice.jobs.length > 0 && <button type="button" className="btn secondary small" disabled={busy} onClick={onRetry}>{t('common.retry')}</button>}
      {offline && <button type="button" className="btn ghost small" onClick={onNetwork}>{t('run.netSettings')}</button>}
      <button type="button" className="btn ghost icon-btn" aria-label={t('common.close')} onClick={onClose}>×</button>
    </div>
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
        <RunButton plan={plan} onRun={go} busy={plan.level === 'active' && !authorised} />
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
  const rows = [['/ · Ctrl+K', 'keys.omni'], ['Enter', 'keys.enter'], ['Ctrl+Enter', 'keys.run'], ['Esc', 'keys.esc'], ['Alt+1 … Alt+9', 'keys.pages'],
    ['Ctrl+J', 'keys.ai'], ['Ctrl+I', 'keys.insp'], ['Ctrl+Shift+A', 'keys.queue'], ['F · + · − · L · H', 'keys.graph'],
    ['P', 'keys.pivot'], ['?', 'keys.help']];
  return (
    <Dialog title={t('keys.title')} onClose={onClose} footer={<button type="button" className="btn primary" onClick={onClose}>{t('common.close')}</button>}>
      <table className="keys"><tbody>{rows.map(([k, d]) => <tr key={k}><th scope="row"><kbd>{k}</kbd></th><td>{t(d)}</td></tr>)}</tbody></table>
      <p className="muted small">{t('keys.note')}</p>
    </Dialog>
  );
}
