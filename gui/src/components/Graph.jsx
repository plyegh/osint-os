import { lazy, Suspense, useEffect, useMemo, useRef, useState } from 'react';
import { useT } from '../lib/i18n.js';
import { moduleTitle } from '../lib/modules.js';
import { formatTs, middle, visible } from '../lib/safe.js';
import { cssVar, ENTITY_TYPES, entityColorVar, entityIconUri, MONO_TYPES, typeLabel } from '../lib/visual.js';
import { EmptyState, EntityIcon, TrustBadge } from './common.jsx';
import { GoneMark } from './Watch.jsx';

let cytoscape = null;       // half of the program: loaded when a graph is first shown
const LARGE = 1500;
const KEY_LABELS = 12;      // best-connected items whose label stays readable when zoomed out
const PADDING = 68;

function graphStyle() {
  const inverse = cssVar('--color-text-inverse', '#0b0f14');
  const typeRules = ENTITY_TYPES.map((ty) => ({
    selector: `node[type = "${ty}"]`,
    style: { 'background-color': cssVar(entityColorVar(ty)), 'background-image': entityIconUri(ty, inverse) },
  }));
  return [
    { selector: 'node', style: {
      width: 32, height: 32, shape: 'ellipse', label: 'data(short)', color: cssVar('--color-graph-node-label'),
      'font-size': 12, 'font-family': cssVar('--font-family-ui', 'sans-serif'), 'text-valign': 'bottom',
      'text-margin-y': 6, 'text-wrap': 'none', 'background-fit': 'none', 'background-width': 18,
      'background-height': 18, 'background-color': cssVar('--color-entity-keyword'),
      'text-background-color': cssVar('--color-graph-canvas'), 'text-background-opacity': 0.7,
      'text-background-padding': 2, 'min-zoomed-font-size': 7,
    } },
    ...typeRules,
    { selector: 'node[trust = "analyst"]', style: { 'border-width': 2, 'border-color': cssVar('--color-trust-analyst') } },
    { selector: 'node.key', style: { 'min-zoomed-font-size': 0, 'z-index': 10 } },
    { selector: 'edge', style: {
      width: 1.5, 'line-color': cssVar('--color-graph-edge'), 'curve-style': 'bezier', 'target-arrow-shape': 'triangle',
      'target-arrow-color': cssVar('--color-graph-edge'), 'arrow-scale': 0.7, label: '',
      color: cssVar('--color-graph-edge-label'), 'font-size': 10,
    } },
    { selector: 'edge:selected, edge.hover, edge.nbr', style: { label: 'data(human)', 'line-color': cssVar('--color-graph-edge-hover'),
      'target-arrow-color': cssVar('--color-graph-edge-hover'), 'text-background-color': cssVar('--color-graph-canvas'),
      'text-background-opacity': 0.8 } },
    { selector: 'node:selected', style: { 'outline-width': 3, 'outline-color': cssVar('--color-graph-node-selected-ring'),
      'outline-offset': 4 } },
    { selector: 'node.gone', style: { 'border-width': 2, 'border-style': 'dashed', 'border-color': cssVar('--color-status-warning'), 'background-opacity': 0.45 } },
    { selector: 'edge.gone', style: { 'line-style': 'dashed', 'line-dash-pattern': [5, 4], 'line-color': cssVar('--color-status-warning'), 'target-arrow-color': cssVar('--color-status-warning') } },
    { selector: '.faded', style: { opacity: 0.35 } },
    { selector: '.new', style: { 'outline-width': 2, 'outline-color': cssVar('--color-graph-node-new-pulse'), 'outline-offset': 2 } },
  ];
}

const CONTACTS = ['registrar', 'registrant', 'abuse', 'administrative', 'technical'];

/** Relation kind in words; unknown kinds stay readable. `role`: what a contact of a registration is ("registrar,abuse"). */
export function relationLabel(kind, t, role) {
  const known = kind === 'registered_by' ? CONTACTS.filter((r) => String(role || '').split(',').includes(r)) : [];
  if (known.length) return known.map((r) => t(`rel.registered_by.${r}`)).join(', ');
  const key = `rel.${kind}`;
  return t(key) === key ? visible(String(kind || '').replace(/_/g, ' ')) : t(key);
}

/** Hash items that only repeat the fingerprint of a file of the case (ux 15). */
export function fileHashes(graph) {
  const out = new Set();
  const other = new Set();
  for (const e of graph.edges.values()) {
    for (const [id, end] of [[e.src, e.dst], [e.dst, e.src]]) {
      if (graph.nodes.get(id)?.type !== 'hash') continue;
      const ofFile = e.kind === 'derived_from' && ['file', 'image'].includes(graph.nodes.get(end)?.type);
      (ofFile ? out : other).add(id);
    }
  }
  other.forEach((id) => out.delete(id));
  return out;
}

function toElements(graph, t) {
  const nodes = [...graph.nodes.values()].map((d) => ({
    group: 'nodes', data: { id: d.id, type: d.type, trust: d.trust, value: d.value, short: middle(d.value, 28) },
  }));
  const edges = [...graph.edges.values()].filter((e) => graph.nodes.has(e.src) && graph.nodes.has(e.dst)).map((e) => ({
    group: 'edges', data: { id: e.id, source: e.src, target: e.dst, kind: e.kind, role: e.role || '', human: relationLabel(e.kind, t, e.role) },
  }));
  return { nodes, edges };
}

const LazyGraph = lazy(async () => {
  cytoscape = (await import('cytoscape')).default;
  return { default: GraphCanvas };
});
export const GraphView = (props) => <Suspense fallback={<div className="skeleton block" />}><LazyGraph {...props} /></Suspense>;

function GraphCanvas({ graph, selected, onSelect, onOpenInspector, onPivot, reduceMotion, streaming, apiRef, positions, gone }) {
  const { t, lang } = useT();
  const host = useRef(null);
  const cyRef = useRef(null);
  const lastLayout = useRef(0);
  const [hiddenTypes, setHiddenTypes] = useState(new Set());
  const [showHashes, setShowHashes] = useState(false);
  const [hiddenCount, setHiddenCount] = useState(0);
  const [find, setFind] = useState('');
  const counts = useMemo(() => {
    const c = {};
    for (const n of graph.nodes.values()) c[n.type] = (c[n.type] || 0) + 1;
    return c;
  }, [graph]);
  const hashes = useMemo(() => fileHashes(graph), [graph]);

  useEffect(() => {
    const cy = cytoscape({
      container: host.current, style: graphStyle(), minZoom: 0.1, maxZoom: 4,
      boxSelectionEnabled: true, selectionType: 'additive', textureOnViewport: false,
    });
    cyRef.current = cy;
    cy.on('tap', 'node', (e) => onSelect(e.target.id()));
    cy.on('dbltap', 'node', (e) => onOpenInspector(e.target.id()));
    cy.on('cxttap', 'node', (e) => { onSelect(e.target.id()); onPivot(e.target.id()); });
    cy.on('tap', (e) => { if (e.target === cy) onSelect(null); });
    cy.on('mouseover', 'edge', (e) => e.target.addClass('hover'));
    cy.on('mouseout', 'edge', (e) => e.target.removeClass('hover'));
    cy.on('zoom', scaleKeys);
    return () => {
      cy.nodes().forEach((n) => { positions?.set(n.id(), { ...n.position() }); });      // back to the same picture after a tab change
      cy.destroy();
      cyRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // labels of the most useful nodes keep a readable size however far the graph is zoomed out
  function scaleKeys() {
    const cy = cyRef.current;
    if (!cy) return;
    const size = Math.min(48, Math.max(12, 11 / cy.zoom()));
    cy.batch(() => {
      cy.nodes('.key').style('font-size', size);
      cy.nodes('[id]').not('.key').removeStyle('font-size');
    });
  }
  function markKeys(sel) {
    const cy = cyRef.current;
    if (!cy) return;
    const n = sel ? cy.getElementById(sel) : cy.collection();
    const top = cy.nodes(':visible').sort((a, b) => b.degree() - a.degree()).slice(0, KEY_LABELS);
    cy.batch(() => { cy.nodes().removeClass('key'); (n.nonempty() ? n.closedNeighborhood().nodes() : top).addClass('key'); });
    scaleKeys();
  }
  function fitView() {
    const cy = cyRef.current;
    if (!cy || cy.nodes(':visible').empty()) return;
    cy.fit(cy.elements(':visible'), PADDING);
    if (cy.zoom() > 1.2) { cy.zoom(1.2); cy.center(cy.elements(':visible')); }
  }

  // new items may land outside the picture
  function outOfView() {
    const cy = cyRef.current;
    if (!cy) return false;
    const b = cy.elements(':visible').renderedBoundingBox({ includeLabels: false });
    return b.x1 < 0 || b.y1 < 0 || b.x2 > cy.width() || b.y2 > cy.height();
  }

  const layout = (fit = false, randomize = false) => {
    const cy = cyRef.current;
    if (!cy || cy.nodes(':visible').empty()) return;
    const animate = !reduceMotion && cy.nodes().length <= 500;
    cy.elements(':visible').layout({ name: 'cose', animate, animationDuration: 400, randomize, fit: false, nodeDimensionsIncludeLabels: true,
      nodeRepulsion: () => 8000, idealEdgeLength: () => 80, numIter: 800, stop: () => { if (fit || outOfView()) fitView(); } }).run();
    lastLayout.current = Date.now();
  };

  // incremental sync: add new elements next to a neighbour; existing nodes keep positions
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    const { nodes, edges } = toElements(graph, t);
    const first = cy.nodes().empty();
    let restored = 0;
    const fresh = [];
    cy.batch(() => {
      if (graph.reset) cy.elements().remove();
      for (const n of nodes) {
        if (cy.getElementById(n.data.id).nonempty()) continue;
        const was = first && positions?.get(n.data.id);
        if (was) { cy.add({ ...n, position: { ...was } }); restored += 1; continue; }
        const nb = edges.find((e) => e.data.target === n.data.id || e.data.source === n.data.id);
        const other = nb && cy.getElementById(nb.data.source === n.data.id ? nb.data.target : nb.data.source);
        const base = other && other.nonempty() ? other.position() : { x: 0, y: 0 };
        n.position = { x: base.x + (Math.random() - 0.5) * 120, y: base.y + (Math.random() - 0.5) * 120 };
        fresh.push(cy.add(n));
      }
      for (const e of edges) if (cy.getElementById(e.data.id).empty()) cy.add(e);
    });
    applyHidden(cy);
    markKeys(selected);
    if (restored) fitView();
    if (fresh.length) {
      if (!reduceMotion) {
        fresh.forEach((n) => n.addClass('new'));
        setTimeout(() => fresh.forEach((n) => n.removeClass('new')), 2000);
      }
      const wait = streaming ? Math.max(0, 1000 - (Date.now() - lastLayout.current)) : 0;
      setTimeout(() => layout(graph.reset || cy.nodes().length === fresh.length, graph.reset && !restored), wait);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graph]);

  // what a repeated check saw leave its source (GoneMark says so in words)
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => { cy.elements().removeClass('gone'); Object.keys(gone || {}).forEach((id) => cy.getElementById(id).addClass('gone')); });
  }, [gone, graph]);

  // selection highlighting: neighbours 100 %, others 35 %
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      cy.elements().removeClass('faded nbr');
      cy.elements().unselect();
      if (selected) {
        const n = cy.getElementById(selected);
        if (n.nonempty() && n.visible()) {
          n.select();
          const hood = n.closedNeighborhood();
          cy.elements().not(hood).addClass('faded');
          hood.edges().addClass('nbr');
        }
      }
    });
    markKeys(selected);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected, graph]);
  useEffect(() => {
    cyRef.current?.edges().forEach((e) => { e.data('human', relationLabel(e.data('kind'), t, e.data('role'))); });
  }, [t]);

  function applyHidden(cy) {
    cy.nodes().forEach((n) => {
      const hide = hiddenTypes.has(n.data('type')) || n.data('userHidden') || (!showHashes && hashes.has(n.id()));
      n.style('display', hide ? 'none' : 'element');
    });
  }
  const seen = useRef(false);
  useEffect(() => {
    if (cyRef.current) { applyHidden(cyRef.current); markKeys(selected); }
    if (seen.current && showHashes) layout(true);
    seen.current = true;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hiddenTypes, showHashes]);
  const toggleType = (ty) => {
    const next = new Set(hiddenTypes);
    if (ty === 'hash' && hashes.size && !showHashes) { next.delete(ty); setShowHashes(true); }
    else if (next.has(ty)) next.delete(ty); else next.add(ty);
    setHiddenTypes(next);
  };

  const api = {
    fit: fitView,
    zoom: (f) => { const cy = cyRef.current; if (cy) cy.zoom({ level: cy.zoom() * f, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } }); },
    relayout: () => layout(true, false),
    hideSelected: () => {
      const cy = cyRef.current;
      if (!cy) return;
      cy.nodes(':selected').forEach((n) => { n.data('userHidden', true); n.style('display', 'none'); });
      setHiddenCount(cy.nodes().filter((n) => n.data('userHidden')).length);
      onSelect(null);
    },
    showHidden: () => {
      const cy = cyRef.current;
      cy?.nodes().forEach((n) => n.data('userHidden', false));
      setHiddenCount(0);
      applyHidden(cy);
    },
    focusNode: (id) => { const n = cyRef.current?.getElementById(id); if (n && n.nonempty()) cyRef.current.animate({ center: { eles: n } }, { duration: reduceMotion ? 0 : 180 }); },
    neighbour: (dir) => {
      const cy = cyRef.current;
      if (!cy) return;
      const cur = selected && cy.getElementById(selected);
      if (!cur || cur.empty()) { const first = cy.nodes(':visible').first(); if (first.nonempty()) onSelect(first.id()); return; }
      const p = cur.position();
      let best = null;
      let bestD = Infinity;
      cy.nodes(':visible').forEach((n) => {
        if (n.id() === cur.id()) return;
        const q = n.position();
        const dx = q.x - p.x;
        const dy = q.y - p.y;
        const ok = { left: dx < 0 && Math.abs(dx) >= Math.abs(dy), right: dx > 0 && Math.abs(dx) >= Math.abs(dy),
          up: dy < 0 && Math.abs(dy) > Math.abs(dx), down: dy > 0 && Math.abs(dy) > Math.abs(dx) }[dir];
        const d = dx * dx + dy * dy;
        if (ok && d < bestD) { best = n; bestD = d; }
      });
      if (best) onSelect(best.id());
    },
  };
  if (apiRef) apiRef.current = api;

  const doFind = (e) => {
    e.preventDefault();
    const q = find.trim().toLowerCase();
    if (!q) return;
    const hit = [...graph.nodes.values()].find((n) => String(n.value).toLowerCase().includes(q));
    if (hit) { onSelect(hit.id); api.focusNode(hit.id); }
  };

  const onKeyDown = (e) => {
    const k = e.key;
    const map = { ArrowLeft: 'left', ArrowRight: 'right', ArrowUp: 'up', ArrowDown: 'down' };
    if (map[k]) { e.preventDefault(); api.neighbour(map[k]); }
    else if (k === 'Enter' && selected) onOpenInspector(selected);
    else if (k === ' ' && selected) { e.preventDefault(); onSelect(null); }
  };

  const empty = graph.nodes.size === 0;
  return (
    <div className="graph-wrap">
      <div className="graph-toolbar" role="toolbar" aria-label={t('graph.view')}>
        <button type="button" className="btn ghost icon-btn" onClick={api.fit} title={t('graph.fit')} aria-label={t('graph.fit')}>⤢</button>
        <button type="button" className="btn ghost icon-btn" onClick={() => api.zoom(1.25)} title={t('graph.zoomIn')} aria-label={t('graph.zoomIn')}>+</button>
        <button type="button" className="btn ghost icon-btn" onClick={() => api.zoom(0.8)} title={t('graph.zoomOut')} aria-label={t('graph.zoomOut')}>−</button>
        <button type="button" className="btn ghost icon-btn" onClick={api.relayout} title={t('graph.relayout')} aria-label={t('graph.relayout')}>↻</button>
        <button type="button" className="btn ghost icon-btn" onClick={api.hideSelected} title={t('graph.hide')} aria-label={t('graph.hide')}>◌</button>
        {hiddenCount > 0 && <button type="button" className="btn ghost small" onClick={api.showHidden}>{t('graph.showHidden', { n: hiddenCount })}</button>}
        <form onSubmit={doFind} className="graph-find" role="search">
          <input id="graph-find" className="input small" type="search" placeholder={t('graph.find')} aria-label={t('graph.find')}
            value={find} onChange={(e) => setFind(e.target.value)} />
        </form>
      </div>
      {graph.nodes.size > LARGE && <div className="banner warn">{t('graph.large')}</div>}
      <div ref={host} className="graph-canvas" tabIndex={0} role="application" aria-label={t('graph.label')}
        onKeyDown={onKeyDown} />
      {empty && <div className="graph-empty"><EmptyState title={t('graph.empty')} /></div>}
      {!empty && (
        <details className="legend" open>
          <summary>{t('graph.legend')}</summary>
          <ul>
            {Object.entries(counts).sort().map(([ty, n]) => {
              const hiddenHere = ty === 'hash' && !showHashes ? hashes.size : 0;
              return (
                <li key={ty}>
                  <label className="legend-row">
                    <input type="checkbox" checked={!hiddenTypes.has(ty) && !hiddenHere} onChange={() => toggleType(ty)} />
                    <EntityIcon type={ty} size={14} /> <span>{typeLabel(ty, lang)}</span>
                    <span className="muted">{hiddenHere ? `${n} · ${t('graph.hiddenHashes')}` : n}</span>
                  </label>
                </li>
              );
            })}
          </ul>
          {Object.keys(gone || {}).length > 0 && <p className="legend-gone">{t('gone.legend')}</p>}
        </details>
      )}
    </div>
  );
}

export function TableView({ graph, selected, onSelect, modules, utc, gone }) {
  const { t, lang } = useT();
  const [q, setQ] = useState('');
  const [sort, setSort] = useState(['type', 1]);
  const rows = [...graph.nodes.values()]
    .filter((n) => !q || String(n.value).toLowerCase().includes(q.toLowerCase()) || n.type.includes(q.toLowerCase()))
    .sort((a, b) => {
      const [k, dir] = sort;
      const av = a[k] ?? '';
      const bv = b[k] ?? '';
      return (av > bv ? 1 : av < bv ? -1 : 0) * dir;
    }).slice(0, 2000);
  const th = (k, label, cls) => (
    <th scope="col" className={cls} aria-sort={sort[0] === k ? (sort[1] > 0 ? 'ascending' : 'descending') : 'none'}>
      <button type="button" className="th-btn" onClick={() => setSort([k, sort[0] === k ? -sort[1] : 1])}>{label}</button>
    </th>
  );
  return (
    <div className="table-wrap">
      <input id="table-find" type="search" className="input search" placeholder={t('table.filter')} aria-label={t('table.filter')}
        value={q} onChange={(e) => setQ(e.target.value)} />
      {rows.length === 0 ? <p className="muted">{t('table.empty')}</p> : (
        <table className="data-table">
          <thead><tr>{th('type', t('table.type'))}{th('value', t('table.value'))}<th scope="col" className="opt">{t('table.sources')}</th>
            {th('trust', t('table.trust'))}{th('last_seen', t('table.lastSeen'), 'opt')}</tr></thead>
          <tbody>
            {rows.map((n) => (
              <tr key={n.id} className={selected === n.id ? 'selected' : ''} aria-selected={selected === n.id}>
                <td><EntityIcon type={n.type} size={14} /> {typeLabel(n.type, lang)}</td>
                <td><button type="button" className={`link-btn ${MONO_TYPES.has(n.type) ? 'mono' : ''}`}
                  onClick={() => onSelect(n.id)}>{middle(n.value, 64)}</button>
                  {gone?.[n.id] && <div><GoneMark gone={gone[n.id]} modules={modules} utc={utc} /></div>}</td>
                <td className="muted opt">{(n.sources || []).filter((m) => m !== 'input').map((m) => moduleTitle(m, lang, modules)).join(', ')}</td>
                <td><TrustBadge trust={n.trust} /></td>
                <td className="muted nowrap opt">{formatTs(n.last_seen, utc)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
