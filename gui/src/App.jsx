import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { addAll, AddFilesButton } from './components/AddFiles.jsx';
import { AiNotesPanel, useAiNotes } from './components/AiNotes.jsx';
import { AiSummary } from './components/AiSummary.jsx';
import { AIPanel } from './components/AIPanel.jsx';
import { AiRefused, QuestionsHint, useAssistant } from './components/Assistant.jsx';
import { caseLabel, CasesPage, NewCaseDialog } from './components/Cases.jsx';
import { DeleteCaseDialog, RemoveItemDialog } from './components/Remove.jsx';
import { Dialog, ExternalLinkDialog, ImportedNote, LiveNote, LoadError, openInShell, Toasts } from './components/common.jsx';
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
import { anyDraft, dropDrafts } from './lib/drafts.js';
import { problem } from './lib/errors.js';
import { isOpenCheck } from './lib/findings.js';
import { guardFocus, tabKeys } from './lib/focus.js';
import { I18nContext, translate, useT } from './lib/i18n.js';
import { hintKey } from './lib/input.js';
import { loadItems, missing } from './lib/items.js';
import { lazyPage } from './lib/lazy.jsx';
import { parsePlace, placeHash } from './lib/place.js';
import { createQueue } from './lib/queue.js';
import { forgetReport } from './lib/report.js';
import { altered, inputName, jobName, mergeRuns, newRun, reduceRun, retryJob, runName, runNotice, totals } from './lib/run.js';
import { count, formatDay, middle, suggestTitle, visible } from './lib/safe.js';
import { LEVEL_ORDER } from './lib/visual.js';
import { zoneOf } from './lib/zones.js';

// loaded when they are opened for the first time
const GuidesPage = lazyPage(() => import('./components/Guides.jsx').then((m) => m.GuidesPage));
const ToolsPage = lazyPage(() => import('./components/Tools.jsx').then((m) => m.ToolsPage));
const ReportsPage = lazyPage(() => import('./components/Report.jsx').then((m) => m.ReportsPage));

/** `total`: items of the case, more than `nodes` when not all are loaded. */
const emptyGraph = (more) => ({ nodes: new Map(), edges: new Map(), total: 0, reset: true, ...more });
const VIEWS = [['findings', 'find.view'], ['graph', 'graph.view'], ['map', 'map.view'], ['table', 'table.view'], ['log', 'log.view']];
// narrower than this, Details lies over the page instead of beside it (styles.css)
const roomForDetails = () => window.innerWidth >= 1280;
const isTyping = (el) => el && (['input', 'textarea', 'select'].includes(el.tagName.toLowerCase()) || el.isContentEditable);

const PICTURES = ['graph', 'map', 'table'];        // what is made from the loaded items
const NEEDS_CASE = ['evidence', 'timeline', 'reports'];
const ADDRESS_AFTER = 400;         // WebKit refuses more than 100 changes of the address in 30 s

export default function App() {
  const [prefs, setPrefsState] = useState({ lang: 'en', theme: 'dark', reduceMotion: false, tz: null, ceilings: {}, lastCase: null, phoneCountry: null });
  const [loc, setLoc] = useState(() => parsePlace(window.location.hash));
  const [sessionLost, setSessionLost] = useState(false);
  const [version, setVersion] = useState('');
  const [liveSystem, setLiveSystem] = useState(false);      // nothing outlives the shutdown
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
  const [hintGone, setHintGone] = useState('');        // the case whose line about the prepared questions was used or closed
  const [run, setRun] = useState(null);
  const [queue, setQueue] = useState(null);          // {i, n, waiting} while something runs (lib/queue.js)
  const [notices, setNotices] = useState({});        // case -> {end: {kind, n, message, jobs, input}, left: {jobs, names}, files: {files, names}}
  const [results, setResults] = useState([]);
  const [ended, setEnded] = useState({});            // case -> runs of the last series, shown check by check
  const [tiles, setTiles] = useState(false);         // start tiles asked for in a case that has items
  const [toasts, setToasts] = useState([]);
  const [extUrl, setExtUrl] = useState(null);
  const openExternal = useCallback((url) => { if (!openInShell(url)) setExtUrl(url); }, []);
  const [newCase, setNewCase] = useState(null);      // {title, pendingRun, pendingFiles}
  const [adding, setAdding] = useState(false);
  const [pivotFor, setPivotFor] = useState(null);    // {id, modules}: `modules` are chosen at the start
  const [removing, setRemoving] = useState(null);    // id of the item to remove
  const [deleting, setDeleting] = useState(null);    // the case to delete
  const [tableType, setTableType] = useState('');    // the table shows only this type
  const [mapAim, setMapAim] = useState(null);        // {id}: the place to bring into the middle of the map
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
  const followed = useRef(new Set()); // runs of this window: each of them is told of once
  const lang = useRef('en');        // the language of now, for what ends much later than it was started
  const work = useRef({});          // what the queue calls, always the functions of the last render
  const line = useRef(null);
  const before = useRef(null);      // what the keyboard was on before the details were opened
  const dockBody = useRef(null);
  const pageBody = useRef(null);
  const back = useRef(loc.case ? loc : null);          // the view and item to open again once their case is read
  const address = useRef(window.location.hash);       // as this page knows it
  const announceAt = useRef(0);
  const announceAcc = useRef({ n: 0, errors: 0 });

  const t = useCallback((k, p) => translate(prefs.lang, k, p), [prefs.lang]);
  lang.current = prefs.lang;
  const say = useCallback((k, p) => translate(lang.current, k, p), []);
  const i18n = useMemo(() => ({ lang: prefs.lang, t }), [prefs.lang, t]);
  const ceiling = (caseName && prefs.ceilings[caseName]) || 'passive';
  const netMode = net?.mode || (net || systemError ? 'unknown' : 'loading');
  const pane = useAssistant();
  const status = securityStatus(system, systemError);
  const tz = zoneOf(prefs);
  const live = !!run && !run.done;
  const inspecting = loc.route === 'investigate' && !!caseName && !!selected;
  const dockOpen = dock.open && (dock.tab === 'ai' || inspecting);
  const findings = useFindings(caseName, dataVersion);
  const watches = useWatches(caseName, dataVersion);
  const aiNotes = useAiNotes(caseName, dataVersion, () => changed());
  // not all items are loaded in a large case: then there may be some
  const hasPictures = useMemo(() => graph.total > graph.nodes.size || [...graph.nodes.values()].some((n) => n.type === 'image' || n.type === 'file'), [graph.nodes, graph.total]);
  // what the investigator added stays as it is, whatever an AI says about it
  const others = useMemo(() => new Set([...aiNotes.others].filter((id) => graph.nodes.get(id)?.trust !== 'analyst')), [aiNotes.others, graph.nodes]);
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
  useEffect(() => {          // the shell and the browser ask before the window with unsaved text is closed (contract D7)
    const ask = (e) => { if (anyDraft()) { e.preventDefault(); e.returnValue = ''; } };
    window.addEventListener('beforeunload', ask);
    return () => window.removeEventListener('beforeunload', ask);
  }, []);
  useEffect(() => guardFocus(document.body, () => document.querySelector('[role="dialog"] button') || document.getElementById('main')), []);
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
      setCasesState({ loading: false, error: problem(e, say) });
    }
  }, [say]);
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
    api.get('/api/health').then((h) => { setVersion(h.version); setLiveSystem(h.live === true); }).catch(() => {});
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
      const [read, g] = await Promise.all([loadItems(name, () => caseRef.current === name), api.get(`${path.case(name)}/graph`)]);
      if (!read) return;
      const nodes = new Map(read.items.map((e) => [e.id, e]));
      const edges = new Map(g.edges.map(({ data: d }) => [d.id, { id: d.id, src: d.source, dst: d.target, kind: d.kind, role: d.role }]));
      if (caseRef.current !== name) return;
      setGraph({ nodes, edges, total: read.total, reset });
      const item = back.current?.case === name && back.current.route !== 'evidence' && back.current.item;
      if (reset) back.current = null;
      if (reset && item && (nodes.has(item) || read.total > nodes.size)) { setSelected(item); setDock({ open: true, tab: 'inspector' }); }
    } catch (e) {
      if (caseRef.current !== name) return;
      back.current = null;
      setGraph((cur) => ({ ...(reset ? emptyGraph() : cur), reset, loading: false, failed: problem(e, say) }));
    }
  }, [say]);

  useEffect(() => {
    caseRef.current = caseName;
    positions.current = new Map();
    pending.current.nodes = [];
    pending.current.edges = [];
    setSelected(null);
    setView((back.current?.case === caseName && back.current.view) || 'findings');
    setTiles(false);
    setTableType('');
    setMapAim(null);
    before.current = null;
    if (curRun.current?.case !== caseName) setResults([]);
    setCaseInfo(null);
    setGraph(emptyGraph({ loading: !!caseName }));
    if (!caseName) { back.current = null; return; }
    api.get(path.case(caseName)).then((info) => { if (caseRef.current === caseName) setCaseInfo(info); })
      .catch((e) => { if (caseRef.current === caseName) { setCaseName(null); if (e.status !== 404) toast(say('top.openFailed', { msg: problem(e, say) }), 'error', 'case'); } });
    loadGraph(caseName, true);
  }, [caseName, loadGraph, say, toast]);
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
      return { ...g, nodes: n2, edges: e2, reset: false };
    });
  }, []);

  /** Follow a run to its end; resolves to its last state, or null when it could not be followed. */
  const followRun = useCallback((name, runId) => new Promise((resolve) => {
    followed.current.add(runId);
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
        setAnnounce(say('run.announce', announceAcc.current));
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
  }), [flush, loadGraph, loadCases, say]);
  useEffect(() => () => esRef.current?.close(), []);

  /** One job {case, kind: runs|pivot|watches/…, body} or {case, run_id} of a run that goes on already: start it and follow it.
   *  false: refused, and that was said. */
  const startOne = useCallback(async (job) => {
    if (job.run_id) return followRun(job.case, job.run_id);
    try {
      const r = await api.post(`/api/cases/${encodeURIComponent(job.case)}/${job.kind}`, job.body);
      return await followRun(job.case, r.run_id);
    } catch (e) {
      const refused = e.code === 'bad_value';
      toast(say('run.failed', { msg: refused ? say(hintKey(job.body.type)) : problem(e, say) }), 'error', 'run');
      return refused ? false : null;
    }
  }, [followRun, toast, say]);

  const note = useCallback((name, patch) => setNotices((all) => ({ ...all, [name]: { ...all[name], ...patch } })), []);

  /** A repeated check: what counts is what is different. False when something else has to be said about it. */
  const reportWatch = useCallback((run) => {
    const kind = runNotice(run);
    if (!run.watch || (kind && kind !== 'offline_partly') || run.status === 'cancelled') return false;
    const { changes: c, first, missed, waiting } = run.watch;
    const key = c ? 'watch.done' : missed >= run.modules_total || waiting ? '' : first ? 'watch.doneFirst' : missed ? 'watch.donePart' : 'watch.doneNone';
    const text = [key && say(key, { n: c }), missed && say('watch.doneMissed', { n: missed }), waiting && say('watch.doneWaiting', { n: waiting })].filter(Boolean).join(' ');
    setAnnounce(text);
    toast(text, missed || waiting ? 'warn' : c ? 'ok' : 'info', `watch ${run.entity?.id || run.run_id}`);
    return true;
  }, [toast, say]);

  /** One message for everything that ended in a case: a banner that stays, or a short toast. */
  const report = useCallback((name, all) => {
    const done = all.filter((x) => !reportWatch(x.run));
    if (!done.length) return;
    const runs = done.map((x) => x.run);
    const sum = mergeRuns(runs);
    const kind = runNotice(sum);
    const n = totals(runs);
    setEnded((e) => ({ ...e, [name]: runs }));
    setAnnounce(say('run.announceEnd', n));       // the last word: live counts lag behind
    if (kind) {
      note(name, { end: { kind, n: sum.codes.offline || 0, message: sum.message || '', input: runName(sum),
        jobs: done.filter((x) => x.run.codes.offline).map((x) => (x.job.kind ? x.job : retryJob(name, x.run))).filter(Boolean) } });
      return;
    }
    // nothing new, for example only ready-made search links: show the item itself, they are there
    if (!n.f && !n.e && sum.status !== 'cancelled' && caseRef.current === name && roomForDetails() && runs[0].entity?.id) {
      setSelected(runs[0].entity.id);
      setDock((d) => (d.open && d.tab === 'ai' ? d : { open: true, tab: 'inspector' }));
    }
    const broken = runs.some(altered);
    if (sum.status === 'cancelled') toast(say('run.cancelled', n), 'info', 'run');
    else toast([say(n.e ? 'run.finished' : 'run.finishedOk', n), broken && say('note.c2pa_altered')].filter(Boolean).join(' · '), n.e || broken ? 'warn' : n.f ? 'ok' : 'info', 'run');
  }, [toast, say, note, reportWatch]);

  // everything that is started goes through one line, so that nothing is hidden or dropped (contract D6)
  work.current = {
    run: startOne,
    onChange: setQueue,
    onEnd: ({ done, left }) => {
      for (const name of new Set(done.map((x) => x.job.case))) report(name, done.filter((x) => x.job.case === name));
      for (const name of new Set(left.map((j) => j.case))) {
        const jobs = left.filter((j) => j.case === name && j.kind);
        if (jobs.length) note(name, { left: { jobs, names: jobs.map(jobName) } });
      }
    },
  };
  line.current ||= createQueue({ run: (j) => work.current.run(j), onChange: (q) => work.current.onChange(q), onEnd: (x) => work.current.onEnd(x) });

  /** Put jobs into the line. `stay`: do not leave the page, for example a repeated check. */
  const enqueue = useCallback((name, jobs, stay = false) => {
    const fresh = jobs.map((j) => ({ ...j, case: name })).filter((j) => !line.current.has(j));
    if (!fresh.length) { if (jobs.length) toast(say('run.already'), 'info', 'queue'); return; }
    if (!line.current.busy) { setNotices((all) => ({ ...all, [name]: undefined })); setEnded((e) => ({ ...e, [name]: undefined })); }
    if (!stay) { setTiles(false); go('investigate'); }
    const front = line.current.add(fresh);
    if (front) toast(say('run.queued', { names: fresh.map(jobName).map((x) => middle(x, 40)).join(', '), n: front }), 'info', 'run');
  }, [go, toast, say]);
  const runWatch = useCallback((name, w) => enqueue(name, [{ kind: `watches/${encodeURIComponent(w.id)}/run`, body: {}, name: w.entity_id.split(':').slice(1).join(':') }], true), [enqueue]);
  const startRun = useCallback((name, body, kind = 'runs') => enqueue(name, [{ body, kind }]), [enqueue]);

  // a run that was started before this window was opened (or in the CLI of this server) is shown again
  useEffect(() => {
    if (!caseName) return;
    api.get(path.runs(caseName)).then(({ live: runs }) => {
      if (caseRef.current !== caseName) return;
      const fresh = (runs || []).filter((x) => !x.done && !followed.current.has(x.run_id));
      if (fresh.length && !line.current.busy) line.current.add(fresh.map((x) => ({ case: caseName, run_id: x.run_id, name: runName(x) })));
    }).catch(() => {});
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
    const stops = line.current.stops;
    try {
      const { jobs, failed } = await addAll(files, async (f) => {
        const added = await uploadFile(name, f);
        if (added.renamed) toast(say('files.renamed'), 'warn');
        return added;
      }, (e) => problem(e, say));
      if (failed.length) {
        const names = failed.map((f) => visible(middle(f.file.name, 40)) + (f.reason ? ` (${f.reason})` : ''));
        note(name, { files: { files: failed.map((f) => f.file), names } });
      }
      if (line.current.stops !== stops) note(name, { left: { jobs, names: jobs.map(jobName) } });        // everything was stopped while they were copied
      else enqueue(name, jobs);
    } finally {
      setAdding(false);
    }
  }, [caseName, enqueue, note, toast, say]);

  const cancelRun = useCallback(() => {
    if (run && !run.done) api.post(`/api/cases/${encodeURIComponent(run.case)}/runs/${encodeURIComponent(run.run_id)}/cancel`).catch(() => {});
  }, [run]);
  const stopRun = useCallback(() => { line.current.stop(); cancelRun(); }, [cancelRun]);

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

  const selectEntity = useCallback((id) => {
    setSelected(id);
    if (!id) return;
    const from = document.activeElement;
    if (from && from !== document.body && !from.closest('.dock')) before.current = from;
    setDock((d) => (d.open && d.tab === 'ai' ? d : { open: true, tab: 'inspector' }));
  }, []);
  /** Close the panel at the side; the keyboard goes back to where it was opened. */
  const closeDock = useCallback((clear) => {
    const inside = !!document.activeElement?.closest('.dock');
    if (clear) setSelected(null);
    setDock((d) => ({ ...d, open: false }));
    if (inside) setTimeout(() => { (before.current?.isConnected ? before.current : document.getElementById('main'))?.focus({ preventScroll: true }); }, 0);
  }, []);

  // ------------------------------------------------------------------ keyboard (ux.md §9)
  useEffect(() => {
    const onKey = (e) => {
      if (document.querySelector('.scrim')) return;                // nothing moves behind an open dialog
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
      if (typing || e.ctrlKey || e.altKey || e.metaKey) return;
      if (e.key === 'Escape' && loc.route === 'investigate' && selected) { closeDock(true); return; }
      if (e.key === '?') { setShowKeys(true); return; }
      if (loc.route !== 'investigate') return;
      if ((e.key === 'p' || e.key === 'P') && selected) { setPivotFor({ id: selected }); return; }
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
  }, [go, focusQueue, closeDock, loc.route, view, selected]);

  /** The checks `modules` of an item once more. What touches the target is shown first, with the list of checks. */
  const retryChecks = (id, names) => {
    if (names.some((m) => (modules.find((x) => x.name === m)?.level || 'passive') !== 'passive')) setPivotFor({ id, modules: names });
    else startRun(caseName, { entity_id: id, modules: names, level_max: 'passive' }, 'pivot');
  };
  const notice = caseName ? notices[caseName] || {} : {};
  const chooseType = () => { omniRef.current?.fill(notice.end?.input || '', true); note(caseName, { end: undefined }); };
  const openView = (v) => { setView(v); setTiles(false); go('investigate'); };
  const showOnMap = (id) => { setMapAim({ id }); if (!roomForDetails()) setDock((d) => ({ ...d, open: false })); openView('map'); };
  const showType = (type) => { setTableType(type); openView('table'); };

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
    else if (action.kind === 'findings') openView('findings');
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
  const removed = (id, res) => {
    setRemoving(null);
    dropDrafts(caseName, id);
    closeDock(true);
    setEnded((e) => ({ ...e, [caseName]: undefined }));
    const n = res?.removed || {};
    toast([t('remove.done', { relations: n.relations ?? 0, notes: n.notes ?? 0, evidence: n.evidence ?? 0 }), n.wiped === false && t('remove.traces')].filter(Boolean).join(' '), n.wiped === false ? 'warn' : 'ok', 'remove');
    changed();
  };
  const deleted = (c) => {
    setDeleting(null);
    line.current.drop(c.name);
    dropDrafts(c.name);
    forgetReport(c.name);
    setNotices((all) => ({ ...all, [c.name]: undefined }));
    toast(t('delCase.done', { title: middle(c.title || c.name, 60) }), 'ok', 'remove');
    if (caseRef.current === c.name) { setCaseName(null); setPrefs({ lastCase: null }); window.location.hash = '#/cases'; }
    loadCases();
  };
  const caseSaved = (info) => { setCaseInfo(info); loadCases(); };
  const changed = () => { loadGraph(caseName, false); setDataVersion((v) => v + 1); };

  // ------------------------------------------------------------------ render
  if (sessionLost) {
    return (
      <I18nContext.Provider value={i18n}>
        <main className="session-lost"><h1>{t('err.session')}</h1><p className="muted">{t('err.sessionHint')}</p></main>
      </I18nContext.Provider>
    );
  }
  const more = missing(graph);
  const hasPlaces = more > 0 || [...graph.nodes.values()].some((n) => n.type === 'geo');
  const openChecks = (findings.list || []).filter(isOpenCheck).length;
  const emptyCase = caseInfo?.counts?.entities === 0 && !graph.nodes.size && findings.list?.length === 0 && !live && !aiNotes.summaryAt;
  const caseTitleNow = caseInfo ? caseLabel(caseInfo, cases, t) : '';
  const caseTitleOf = (name) => { const c = cases.find((x) => x.name === name); return c ? caseLabel(c, cases, t) : name; };
  const start = <StartScreen onGuide={(id) => go('guides', id)} onChoose={(types) => omniRef.current?.choose(types)} onPickFile={() => fileRef.current?.click()} busy={adding} />;

  return (
    <I18nContext.Provider value={i18n}>
      <a href="#main" className="skip-link" onClick={(e) => { e.preventDefault(); document.getElementById('main')?.focus(); }}>{t('skip')}</a>
      <div className={`app ${dockOpen ? 'dock-open' : ''}`}>
        <TopBar cases={cases} caseName={caseName} onCase={openCase} onNewCase={() => setNewCase({ title: '' })}
          omni={<OmniInput ref={omniRef} modules={modules} modulesError={modulesError} reloadModules={loadModules}
            ceiling={ceiling} onRun={onOmniRun} onOpenExternal={openExternal}
            hasCase={!!caseName} onCaseSettings={() => { go('settings', 'case'); setTimeout(() => document.querySelector('input[name="ceiling"]:checked')?.focus(), 100); }} onNewCase={() => setNewCase({ title: '', stay: true })}
            phoneCountry={prefs.phoneCountry} onPhoneCountry={(c) => setPrefs({ phoneCountry: c })} />}
          addFiles={<AddFilesButton pickRef={fileRef} onFiles={(files) => addFiles(files)} busy={adding} />}
          netMode={netMode} status={status} pending={pendingCount} onApprovals={focusQueue}
          aiOpen={dockOpen && dock.tab === 'ai'} onToggleAI={() => setDock((d) => ({ open: !(d.open && d.tab === 'ai'), tab: 'ai' }))}
          onSettings={(s) => go('settings', s)} onHelp={() => setShowKeys(true)} />
        <NavRail route={route} go={go} hasCase={!!caseName} news={news} />
        <main id="main" tabIndex={-1} className="main">
          <RunStrip run={run} queue={queue} caseTitle={run && run.case !== caseName ? caseTitleOf(run.case) : ''} modules={modules} onSkip={cancelRun} onStop={stopRun} />
          {notice.end && <RunNotice notice={notice.end} busy={live} onClose={() => note(caseName, { end: undefined })} onChooseType={chooseType}
            onRetry={() => { note(caseName, { end: undefined }); enqueue(caseName, notice.end.jobs); }} onNetwork={() => go('settings', 'network')} />}
          {notice.left && <LeftNotice text={t('run.left', { names: someNames(notice.left.names, t) })} action={t('run.doLeft')} onClose={() => note(caseName, { left: undefined })}
            onAction={() => { note(caseName, { left: undefined }); enqueue(caseName, notice.left.jobs); }} />}
          {notice.files && <LeftNotice danger text={t('files.notAnalysed', { names: someNames(notice.files.names, t) })} action={t('common.retry')} onClose={() => note(caseName, { files: undefined })}
            onAction={() => { note(caseName, { files: undefined }); addFiles(notice.files.files); }} />}
          <AiRefused key={`refused ${caseName || ''}`} refused={aiNotes.refused} caseInfo={caseInfo} onCaseSaved={caseSaved} />
          {pane.open && pane.case === caseName && !(dockOpen && dock.tab === 'ai') && hintGone !== caseName
            && <QuestionsHint onHide={() => setHintGone(caseName)} onShow={() => { setHintGone(caseName); setDock({ open: true, tab: 'ai' }); }} />}
          {guide && route !== 'guides' && (
            <div className="guide-line"><span className="guide-line-title">{t('guide.following', { title: guide.title })}</span>
              <button type="button" className="btn secondary small" onClick={() => go('guides', guide.id)}>{t('guide.back')}</button>
              <button type="button" className="btn ghost icon-btn" aria-label={t('guide.leave')} onClick={() => setGuide(null)}>×</button></div>
          )}
          <div className="main-scroll" ref={pageBody}>
          {liveSystem && ['cases', 'start', 'reports'].includes(route) && <LiveNote />}
          {route === 'cases' && <CasesPage cases={cases} {...casesState} onOpen={openCase} onNew={() => setNewCase({ title: '' })}
            onImported={async ({ name, imported, before }) => {
              await loadCases();
              openCase(name);
              const lost = Number(imported?.missing_evidence) || 0;
              toast([t('imp.done'), lost > 0 && t('imported.missing', { n: lost }),
                before?.length > 0 && t('imported.again', { names: before.slice(0, 3).map((x) => middle(x, 40)).join(', ') })].filter(Boolean).join(' '),
              lost || before?.length ? 'warn' : 'ok', 'import');
            }} onRetry={loadCases} onDelete={setDeleting} tz={tz} />}
          {route === 'start' && prefsRead && <StartScreen onGuide={(id) => go('guides', id)} onChoose={(types) => omniRef.current?.choose(types)}
            onPickFile={() => fileRef.current?.click()} busy={adding}
            saves={!caseName ? t('start.savesNew') : caseInfo ? t('start.saves', { title: middle(caseTitleNow, 60) }) : ''} />}
          {route === 'guides' && <GuidesPage id={loc.sub} backTo={guide?.id === loc.sub ? guide.step : null} caseName={caseName} caseTitle={caseTitleNow} nodes={graph.nodes} selected={selected}
            onOpen={(id) => go('guides', id)} onAction={guideAction} onNoted={changed} toast={toast}
            onNewCase={(title) => setNewCase({ title: suggestTitle(title), stay: true })} />}
          {route === 'tools' && <ToolsPage group={loc.sub} onGroup={(sub) => setLoc((l) => ({ ...l, sub }))} word={toolWord} onWord={setToolWord}
            modules={modules} modulesError={modulesError} ceiling={ceiling} caseName={caseName} caseTitle={caseTitleNow}
            onRun={(types, mods) => omniRef.current?.choose(types, mods)} onPickFile={() => fileRef.current?.click()} busy={adding}
            onOpenExternal={openExternal} onNewCase={() => setNewCase({ title: '', stay: true })} onAdded={changed} toast={toast} />}
          {route === 'investigate' && caseName && (
            <div className="investigate">
              <div className="view-switch" role="tablist" onKeyDown={tabKeys} aria-label={t('nav.investigate')}>
                {VIEWS.map(([v, key]) => (
                  <button key={v} type="button" role="tab" aria-selected={view === v && !tiles} className={view === v && !tiles ? 'on' : ''}
                    onClick={() => { setView(v); setTiles(false); }}>
                    {t(key)}{v === 'findings' && openChecks > 0 && <span className="count-badge">{openChecks}</span>}</button>
                ))}
                {!emptyCase && <button type="button" className={`btn ghost small more-tiles ${tiles ? 'on' : ''}`} aria-pressed={tiles} onClick={() => setTiles((x) => !x)}>
                  <span aria-hidden="true">＋</span> {t('start.more')}</button>}
                {caseInfo && <span className="muted small case-line">{middle(caseLabel(caseInfo, cases, t), 60)}{caseInfo.imported && ` · ${t('imported.short', { date: formatDay(caseInfo.imported.at, tz) })}`}</span>}
              </div>
              {!tiles && PICTURES.includes(view) && (graph.failed ? <LoadError text={t('items.failed')} why={graph.failed} retry={() => loadGraph(caseName, true)} />
                : more > 0 && <p className="banner info part-note" role="note">{t('items.part', { n: count(graph.nodes.size, prefs.lang), total: count(graph.total, prefs.lang) })}</p>)}
              {!tiles && PICTURES.includes(view) && graph.loading && !graph.nodes.size && <p className="muted part-note" role="status">{t('common.loading')}</p>}
              {(tiles || (view === 'findings' && emptyCase)) && <div className="start-scroll">{start}</div>}
              {!tiles && view === 'findings' && !emptyCase && <FindingsView findings={findings} graph={graph} modules={modules} onSelect={selectEntity} onRetry={retryChecks} onShowType={showType} imported={caseInfo?.imported}
                onInvestigate={(value) => omniRef.current?.fill(value)} busy={live}
                top={<>{(findings.list || []).some((f) => f.status !== 'open') && <ImportedNote imported={caseInfo?.imported} tz={tz} />}
                  {!live && ended[caseName] && <RunResults runs={ended[caseName]} modules={modules} onSelect={selectEntity} onClose={() => setEnded((e) => ({ ...e, [caseName]: undefined }))} onOcrLangs={ocrLangs}
                    next={{ more: (id) => setPivotFor({ id }), tools: () => { setToolWord(''); go('tools', 'people'); }, again: (value) => omniRef.current?.fill(value) }} />}
                  <AiSummary key={`summary ${caseName}`} caseName={caseName} at={aiNotes.summaryAt} onOpen={openExternal} onRemoved={changed} tz={tz} />
                  <AiNotesPanel key={caseName} notes={aiNotes} nodes={graph.nodes} onSelect={selectEntity} tz={tz} /></>} />}
              {!tiles && view === 'graph' && <GraphView caseName={caseName} graph={graph} selected={selected} onSelect={selectEntity}
                onOpenInspector={(id) => { setSelected(id); setDock({ open: true, tab: 'inspector' }); }}
                onPivot={(id) => setPivotFor({ id })} reduceMotion={prefs.reduceMotion} apiRef={graphApi} positions={positions.current} gone={watches.gone} others={others} modules={modules} imported={caseInfo?.imported} />}
              {!tiles && view === 'map' && <MapView graph={graph} selected={selected} onSelect={selectEntity} aim={mapAim} />}
              {!tiles && view === 'table' && <TableView caseName={caseName} graph={graph} selected={selected} onSelect={selectEntity} modules={modules} tz={tz} gone={watches.gone} others={others} type={tableType} setType={setTableType} imported={caseInfo?.imported} />}
              {!tiles && view === 'log' && <RunLogView results={run?.case === caseName ? results : []} onSelect={selectEntity} caseName={caseName}
                version={dataVersion} modules={modules} tz={tz} imported={caseInfo?.imported} />}
            </div>
          )}
          {route === 'evidence' && <EvidencePage caseName={caseName} version={dataVersion} modules={modules} focusSha={evidenceFocus} onFocus={setEvidenceFocus}
            onSelectEntity={(id) => { selectEntity(id); go('investigate'); }} onOpenExternal={openExternal} tz={tz} imported={caseInfo?.imported} />}
          {route === 'timeline' && <TimelinePage caseName={caseName} imported={caseInfo?.imported} version={dataVersion} modules={modules} tz={tz}
            tab={loc.sub} setTab={(tab) => go('timeline', tab)} graph={graph} watches={watches} busy={live} onRun={(w) => runWatch(caseName, w)} onSeen={watches.reload}
            onSelect={(id) => { selectEntity(id); go('investigate'); }} onSettings={() => go('settings', 'watch')} />}
          {route === 'reports' && <ReportsPage key={caseName} caseName={caseName} caseTitle={caseTitleNow} findings={findings.list}
            onKept={(saved) => toast(t(saved ? 'rep.draft.saved' : 'rep.draft.kept'), saved ? 'ok' : 'error', 'draft')}
            onFindings={() => openView('findings')} imported={caseInfo?.imported} hasPlaces={hasPlaces} tz={tz} />}
          {route === 'settings' && <SettingsPage section={loc.sub} setSection={(s) => go('settings', s)} system={system} net={net}
            systemError={systemError} refreshSystem={loadSystem} caseInfo={caseInfo}
            onCaseSaved={caseSaved} prefs={prefs} setPrefs={setPrefs} ceiling={ceiling}
            setCeiling={(l) => setPrefs({ ceilings: { ...prefs.ceilings, [caseName]: l } })} running={live}
            version={version} tz={tz} onOpenExternal={openExternal} onKeys={() => setShowKeys(true)} onDelete={() => setDeleting(caseInfo)} />}
          </div>
        </main>
        {dockOpen && (
          <aside className="dock" aria-label={dock.tab === 'ai' ? t('ai.title') : t('insp.title')}>
            <div className="dock-tabs" role="tablist" onKeyDown={tabKeys}>
              {inspecting && <button type="button" role="tab" aria-selected={dock.tab === 'inspector'} className={dock.tab === 'inspector' ? 'on' : ''}
                onClick={() => setDock({ open: true, tab: 'inspector' })} aria-keyshortcuts="Control+I">{t('insp.title')}</button>}
              <button type="button" role="tab" aria-selected={dock.tab === 'ai'} className={dock.tab === 'ai' ? 'on' : ''}
                onClick={() => setDock({ open: true, tab: 'ai' })} aria-keyshortcuts="Control+J">
                {t('ai.title')}{pendingCount > 0 && <span className="count-badge">⚑ {pendingCount}</span>}</button>
              <span className="spacer" />
              <button type="button" className="btn ghost icon-btn" aria-label={t('common.close')} onClick={() => closeDock(dock.tab === 'inspector')}>×</button>
            </div>
            <div className="dock-body" ref={dockBody} hidden={dock.tab !== 'inspector'}>
              <Inspector caseName={caseName} entityId={selected} version={dataVersion} modules={modules} onSelect={selectEntity}
                onRun={(body) => startRun(caseName, body)} busy={live} phoneCountry={prefs.phoneCountry}
                onPhoneCountry={(c) => setPrefs({ phoneCountry: c })} onPivot={(id) => setPivotFor({ id })} onOpenExternal={openExternal}
                watches={watches} onWatch={setWatchFor} imported={caseInfo?.imported} onRemove={setRemoving} onShowOnMap={showOnMap}
                failed={(findings.list || []).filter((f) => f.kind === 'module_failed' && f.status === 'open' && f.entity_id === selected)} onRetry={retryChecks} onWatchRun={(w) => runWatch(caseName, w)} onShowChanges={() => go('timeline', 'changes')}
                onOcrLangs={ocrLangs} onShowEvidence={(sha) => { setEvidenceFocus(sha); go('evidence'); }} tz={tz} />
            </div>
            <div className="dock-body" hidden={dock.tab !== 'ai'}>
              <AIPanel key={caseName || ''} nodes={graph.nodes} chosen={selected} caseInfo={caseInfo} hasPictures={hasPictures} onOpenExternal={openExternal} onOpenSettings={() => go('settings', 'ai')}
                approvals={approvals} approvalsError={approvalsError} receipts={receipts} netMode={netMode}
                onResolve={resolveApproval} reduceMotion={prefs.reduceMotion} tz={tz} queueRef={queueRef}
                onApprovalHint={loadApprovals} composerRef={composerRef} active={dock.tab === 'ai'}
                pane={pane} paneTitle={pane.case ? caseTitleOf(pane.case) : ''} onCaseSaved={caseSaved}
                onAssistantOpened={() => setDock((d) => ({ ...d, open: false }))}
                onCases={() => { if (!roomForDetails()) setDock((d) => ({ ...d, open: false })); go('cases'); }} />
            </div>
          </aside>
        )}
        <StatusBar run={run} ceiling={ceiling} netMode={netMode} tz={tz} live={liveSystem} onTime={() => go('settings', 'appearance')} />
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
      {pivotFor && caseName && <PivotDialog entityId={pivotFor.id} chosen={pivotFor.modules} node={graph.nodes.get(pivotFor.id)} modules={modules} ceiling={ceiling}
        onClose={() => setPivotFor(null)} onRun={(body) => { setPivotFor(null); startRun(caseName, body, 'pivot'); }} />}
      {watchFor && caseName && <WatchDialog caseName={caseName} entityId={watchFor} modules={modules} busy={live} onClose={() => setWatchFor(null)}
        onAdded={(w, autoFailed) => {
          setWatchFor(null);
          setNewWatch(w.id);
          watches.reload();
          if (autoFailed) toast(t('auto.failed'), 'error');
          runWatch(caseName, w);
        }} />}
      {removing && caseName && <RemoveItemDialog caseName={caseName} entityId={removing} node={graph.nodes.get(removing)} watched={watches.list.some((w) => w.entity_id === removing)} onClose={() => setRemoving(null)} onDone={(res) => removed(removing, res)} />}
      {deleting && <DeleteCaseDialog c={deleting} label={caseLabel(deleting, cases, t)} onClose={() => setDeleting(null)} onDone={() => deleted(deleting)} />}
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

/** What was not done, with the way to do it now: it stays until somebody has seen it. */
function LeftNotice({ text, action, danger, onAction, onClose }) {
  const { t } = useT();
  return (
    <div className={`banner run-notice ${danger ? 'danger' : 'warn'}`} role="alert">
      <span className="wrap">{text}</span>
      <span className="spacer" />
      <button type="button" className="btn secondary small" onClick={onAction}>{action}</button>
      <button type="button" className="btn ghost icon-btn" aria-label={t('common.close')} onClick={onClose}>×</button>
    </div>
  );
}
const someNames = (names, t) => names.slice(0, 6).map((x) => middle(x, 90)).join(', ') + (names.length > 6 ? ` ${t('common.more', { n: names.length - 6 })}` : '');

function PivotDialog({ entityId, chosen, node, modules, ceiling, onClose, onRun }) {
  const { t } = useT();
  const type = node?.type || entityId.split(':')[0];
  const list = useMemo(() => modulesForType(modules, type), [modules, type]);
  const [checked, setChecked] = useState(() => { const can = list.filter((m) => LEVEL_ORDER[m.level] <= LEVEL_ORDER[ceiling]);
    return chosen ? new Set(can.filter((m) => m.available && chosen.includes(m.name)).map((m) => m.name)) : defaultChecked(can); });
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
