import cytoscape from 'cytoscape';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useT } from '../lib/i18n.js';
import { formatTs, middle, visible } from '../lib/safe.js';
import { cssVar, ENTITY_TYPES, entityColorVar, entityIconUri, MONO_TYPES, typeLabel } from '../lib/visual.js';
import { EmptyState, EntityIcon, LevelBadge, TrustBadge } from './common.jsx';

const LARGE = 1500;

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
    { selector: '.faded', style: { opacity: 0.35 } },
    { selector: '.new', style: { 'outline-width': 2, 'outline-color': cssVar('--color-graph-node-new-pulse'), 'outline-offset': 2 } },
  ];
}

const human = (kind) => String(kind || '').replace(/_/g, ' ');

function toElements(graph) {
  const nodes = [...graph.nodes.values()].map((d) => ({
    group: 'nodes', data: { id: d.id, type: d.type, trust: d.trust, value: d.value, short: middle(d.value, 28) },
  }));
  const edges = [...graph.edges.values()].filter((e) => graph.nodes.has(e.src) && graph.nodes.has(e.dst)).map((e) => ({
    group: 'edges', data: { id: e.id, source: e.src, target: e.dst, kind: e.kind, human: human(e.kind) },
  }));
  return { nodes, edges };
}

export function GraphView({ graph, selected, onSelect, onOpenInspector, onPivot, reduceMotion, streaming, apiRef }) {
  const { t, lang } = useT();
  const host = useRef(null);
  const cyRef = useRef(null);
  const lastLayout = useRef(0);
  const [hiddenTypes, setHiddenTypes] = useState(new Set());
  const [hiddenCount, setHiddenCount] = useState(0);
  const [find, setFind] = useState('');
  const counts = useMemo(() => {
    const c = {};
    for (const n of graph.nodes.values()) c[n.type] = (c[n.type] || 0) + 1;
    return c;
  }, [graph]);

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
    return () => cy.destroy();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const layout = (fit = false, randomize = false) => {
    const cy = cyRef.current;
    if (!cy || cy.nodes().length === 0) return;
    const animate = !reduceMotion && cy.nodes().length <= 500;
    cy.layout({ name: 'cose', animate, animationDuration: 400, randomize, fit, padding: 40, nodeDimensionsIncludeLabels: true,
      nodeRepulsion: () => 8000, idealEdgeLength: () => 80, numIter: 800 }).run();
    lastLayout.current = Date.now();
  };

  // incremental sync: add new elements next to a neighbour; existing nodes keep positions
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    const { nodes, edges } = toElements(graph);
    const fresh = [];
    cy.batch(() => {
      if (graph.reset) cy.elements().remove();
      for (const n of nodes) {
        if (cy.getElementById(n.data.id).nonempty()) continue;
        const nb = edges.find((e) => e.data.target === n.data.id || e.data.source === n.data.id);
        const other = nb && cy.getElementById(nb.data.source === n.data.id ? nb.data.target : nb.data.source);
        const base = other && other.nonempty() ? other.position() : { x: 0, y: 0 };
        n.position = { x: base.x + (Math.random() - 0.5) * 120, y: base.y + (Math.random() - 0.5) * 120 };
        fresh.push(cy.add(n));
      }
      for (const e of edges) if (cy.getElementById(e.data.id).empty()) cy.add(e);
    });
    applyHidden(cy, hiddenTypes);
    if (fresh.length) {
      if (!reduceMotion) {
        fresh.forEach((n) => n.addClass('new'));
        setTimeout(() => fresh.forEach((n) => n.removeClass('new')), 2000);
      }
      const wait = streaming ? Math.max(0, 1000 - (Date.now() - lastLayout.current)) : 0;
      setTimeout(() => layout(graph.reset || cy.nodes().length === fresh.length, graph.reset), wait);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graph]);

  // selection highlighting: neighbours 100 %, others 35 %
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => {
      cy.elements().removeClass('faded nbr');
      cy.elements().unselect();
      if (selected) {
        const n = cy.getElementById(selected);
        if (n.nonempty()) {
          n.select();
          const hood = n.closedNeighborhood();
          cy.elements().not(hood).addClass('faded');
          hood.edges().addClass('nbr');
        }
      }
    });
  }, [selected, graph]);

  function applyHidden(cy, types) {
    cy.nodes().forEach((n) => {
      const hide = types.has(n.data('type')) || n.data('userHidden');
      n.style('display', hide ? 'none' : 'element');
    });
  }
  useEffect(() => { if (cyRef.current) applyHidden(cyRef.current, hiddenTypes); }, [hiddenTypes]);

  const api = {
    fit: () => cyRef.current?.fit(undefined, 40),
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
      applyHidden(cy, hiddenTypes);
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
            {Object.entries(counts).sort().map(([ty, n]) => (
              <li key={ty}>
                <label className="legend-row">
                  <input type="checkbox" checked={!hiddenTypes.has(ty)} onChange={() => {
                    const next = new Set(hiddenTypes);
                    if (next.has(ty)) next.delete(ty); else next.add(ty);
                    setHiddenTypes(next);
                  }} />
                  <EntityIcon type={ty} size={14} /> <span>{typeLabel(ty, lang)}</span> <span className="muted">{n}</span>
                </label>
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

export function TableView({ graph, selected, onSelect, utc }) {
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
  const th = (k, label) => (
    <th scope="col" aria-sort={sort[0] === k ? (sort[1] > 0 ? 'ascending' : 'descending') : 'none'}>
      <button type="button" className="th-btn" onClick={() => setSort([k, sort[0] === k ? -sort[1] : 1])}>{label}</button>
    </th>
  );
  return (
    <div className="table-wrap">
      <input type="search" className="input search" placeholder={t('table.filter')} aria-label={t('table.filter')}
        value={q} onChange={(e) => setQ(e.target.value)} />
      {rows.length === 0 ? <p className="muted">{t('table.empty')}</p> : (
        <table className="data-table">
          <thead><tr>{th('type', t('table.type'))}{th('value', t('table.value'))}<th scope="col">{t('table.sources')}</th>
            {th('trust', t('table.trust'))}{th('last_seen', t('table.lastSeen'))}</tr></thead>
          <tbody>
            {rows.map((n) => (
              <tr key={n.id} className={selected === n.id ? 'selected' : ''} aria-selected={selected === n.id}>
                <td><EntityIcon type={n.type} size={14} /> {typeLabel(n.type, lang)}</td>
                <td><button type="button" className={`link-btn ${MONO_TYPES.has(n.type) ? 'mono' : ''}`}
                  onClick={() => onSelect(n.id)}>{middle(n.value, 64)}</button></td>
                <td className="muted">{(n.sources || []).map(visible).join(', ')}</td>
                <td><TrustBadge trust={n.trust} /></td>
                <td className="muted nowrap">{formatTs(n.last_seen, utc)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

/** Bottom sheet listing streamed findings, newest first (ux.md §3.3). */
export function ResultsSheet({ results, onSelect }) {
  const { t, lang } = useT();
  const [open, setOpen] = useState(true);
  if (!results.length) return null;
  return (
    <section className={`results-sheet ${open ? 'open' : ''}`} aria-label={t('graph.results')}>
      <button type="button" className="sheet-handle" aria-expanded={open} onClick={() => setOpen(!open)}>
        {t('graph.results')} ({results.length}) {open ? '▾' : '▴'}
      </button>
      {open && (
        <ul className="results">
          {results.map((r) => (
            <li key={r.key} className={`result-row ${r.fresh ? 'fresh' : ''} ${r.kind === 'module_error' ? 'err' : ''}`}>
              <span className="muted mono small">{visible(r.module)}</span>
              {r.kind === 'entity' && (
                <button type="button" className="link-btn" onClick={() => onSelect(r.data.id)}>
                  <EntityIcon type={r.data.type} size={14} /> <span className="sr-only">{typeLabel(r.data.type, lang)}</span>
                  <span className="mono">{middle(r.data.value, 60)}</span></button>
              )}
              {r.kind === 'relation' && <span className="mono small">{middle(r.data.src, 30)} → {human(r.data.kind)} → {middle(r.data.dst, 30)}</span>}
              {r.kind === 'module_error' && <span>⚠ {visible(r.data.message)}</span>}
              {r.kind === 'module_finished' && <span className="muted">✓ {r.data.findings}</span>}
              {r.kind === 'module_started' && <span className="muted"><LevelBadge level={r.data.level} /></span>}
              {r.kind === 'log' && <span className="muted">{visible(r.data.message)}</span>}
              {r.fresh && <span className="new-badge">new</span>}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
