import { useEffect, useMemo, useRef, useState } from 'react';
import { api as server, path } from '../lib/api.js';
import { useT } from '../lib/i18n.js';
import { startLayout } from '../lib/layout.js';
import { moduleTitle } from '../lib/modules.js';
import { findHits, labelsThatFit, mostConnected } from '../lib/graph.js';
import { missing, searchItems } from '../lib/items.js';
import { problem } from '../lib/errors.js';
import { cameAlong, count, formatTs, middle, visible } from '../lib/safe.js';
import { cssVar, ENTITY_TYPES, entityColorVar, entityIconUri, MONO_TYPES, typeLabel } from '../lib/visual.js';
import { Certainty, CertaintyNotes, EmptyState, EntityChip, EntityIcon, TrustBadge } from './common.jsx';
import { GoneMark } from './Watch.jsx';

let cytoscape = null;       // half of the program: loaded after the start
const LARGE = 1500;
const KEY_LABELS = 12;      // best-connected items whose label stays readable when zoomed out
const PADDING = 68;
const LINE = 58;            // height of an item with its label
const MANY_EDGES = 400;     // from here on the lines are left out while the picture moves
const KEY_SIZES = [12, 14, 16, 19, 22, 26, 30, 38, 48, 60, 76];
const ARROWS_FROM = 0.6;    // zoom from which an arrow head can be seen
const READABLE = 7;         // pixels; smaller labels are not drawn

function graphStyle() {
  const inverse = cssVar('--color-text-inverse', '#0b0f14');
  // cytoscape goes through every letter of a style for every item: short values are drawn sooner
  const font = 'Inter Variable,Inter,Noto Sans CJK KR,sans-serif';
  const line = cssVar('--color-graph-edge');
  const typeRules = ENTITY_TYPES.map((ty) => ({
    selector: `node[type = "${ty}"]`,
    style: { 'background-color': cssVar(entityColorVar(ty)), 'background-image': entityIconUri(ty, inverse) },
  }));
  return [
    { selector: 'node', style: {
      width: 32, height: 32, shape: 'ellipse', label: 'data(short)', color: cssVar('--color-graph-node-label'),
      'font-size': 12, 'font-family': font, 'text-valign': 'bottom',
      'text-margin-y': 6, 'text-wrap': 'none', 'background-fit': 'none', 'background-width': 18,
      'background-height': 18, 'background-color': cssVar('--color-entity-keyword'),
      'text-background-color': cssVar('--color-graph-canvas'), 'text-background-opacity': 0.7,
      'text-background-padding': 2, 'min-zoomed-font-size': READABLE,
    } },
    ...typeRules,
    { selector: 'node[trust = "analyst"]', style: { 'border-width': 2, 'border-color': cssVar('--color-trust-analyst') } },
    { selector: 'node.key', style: { 'min-zoomed-font-size': 0, 'z-index': 10 } },
    { selector: 'node.other', style: { 'background-opacity': 0.3, 'background-image-opacity': 0.6, 'text-opacity': 0.6 } },         // somebody else, says an AI
    { selector: 'node.mute', style: { 'text-opacity': 0, 'text-background-opacity': 0 } },
    { selector: 'edge', style: {
      width: 1.5, 'line-color': line, 'font-family': font, 'curve-style': 'straight', 'target-arrow-shape': 'triangle',
      'target-arrow-color': line, 'arrow-scale': 0.7, label: '',
      color: cssVar('--color-graph-edge-label'), 'font-size': 10, 'min-zoomed-font-size': READABLE,
    } },
    { selector: 'edge[?beside]', style: { 'curve-style': 'bezier' } },
    // far away nobody sees an arrow head, and lines without one are drawn sooner
    { selector: 'edge.plain', style: { 'curve-style': 'haystack', 'haystack-radius': 0, 'target-arrow-shape': 'none' } },
    { selector: 'edge[role = "looks_alike"]', style: { 'line-style': 'dotted', 'target-arrow-shape': 'none' } },          // it says nothing about a direction
    { selector: 'edge.shown, edge.hover, edge.nbr', style: { label: 'data(human)', 'line-color': cssVar('--color-graph-edge-hover'),
      'target-arrow-color': cssVar('--color-graph-edge-hover'), 'text-background-color': cssVar('--color-graph-canvas'),
      'text-background-opacity': 0.8 } },
    { selector: 'node:selected', style: { 'outline-width': 3, 'outline-color': cssVar('--color-graph-node-selected-ring'),
      'outline-offset': 4 } },
    { selector: 'node.gone', style: { 'border-width': 2, 'border-style': 'dashed', 'border-color': cssVar('--color-status-warning'), 'background-opacity': 0.45 } },
    { selector: 'edge.gone', style: { 'line-style': 'dashed', 'line-dash-pattern': [5, 4], 'line-color': cssVar('--color-status-warning'), 'target-arrow-color': cssVar('--color-status-warning') } },
    { selector: 'node.off', style: { display: 'none' } },
    { selector: '.faded', style: { opacity: 0.35 } },
    { selector: '.new', style: { 'outline-width': 2, 'outline-color': cssVar('--color-graph-node-new-pulse'), 'outline-offset': 2 } },
  ];
}

const CONTACTS = ['registrar', 'registrant', 'abuse', 'administrative', 'technical'];

/** Relation kind in words; unknown kinds stay readable. `role`: what a contact of a registration is ("registrar,abuse"). */
export function relationLabel(kind, t, role) {
  if (kind === 'links_to' && role === 'looks_alike') return t('rel.looks_alike');          // never "the same"
  if (kind === 'derived_from' && role === 'video_frame') return t('rel.video_frame');
  if (kind === 'mentions' && role === 'participant') return t('rel.participant');
  const known = kind === 'registered_by' ? CONTACTS.filter((r) => String(role || '').split(',').includes(r)) : [];
  if (known.length) return known.map((r) => t(`rel.registered_by.${r}`)).join(', ');
  const key = `rel.${kind}`;
  return t(key) === key ? visible(String(kind || '').replace(/_/g, ' ')) : t(key);
}

// nothing in these says a direction: the same words at both ends
const EVEN = ['same_as', 'looks_alike'];
/** The same relation seen from the item it points to: "is the address of", never the words of the other end. */
export function incomingLabel(kind, t, role) {
  const as = role === 'looks_alike' || (kind === 'derived_from' && role === 'video_frame') || (kind === 'mentions' && role === 'participant') ? role : kind;
  if (EVEN.includes(as)) return relationLabel(kind, t, role);
  const known = kind === 'registered_by' ? CONTACTS.filter((r) => String(role || '').split(',').includes(r)) : [];
  if (known.length) return known.map((r) => t(`rel.in.registered_by.${r}`)).join(', ');
  const key = `rel.in.${as}`;
  return t(key) === key ? t('rel.toHere', { kind: relationLabel(kind, t, role) }) : t(key);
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

let ruler = null;
/** Width of a label on the canvas; about right where there is no canvas (tests). */
function labelWidth(text) {
  if (ruler === null) {
    try { ruler = document.createElement('canvas').getContext('2d') || false; } catch { ruler = false; }
    if (ruler) ruler.font = `12px ${cssVar('--font-family-ui', 'sans-serif')}`;
  }
  return ruler ? ruler.measureText(text).width : text.length * 6.6;
}

function toElements(graph, t) {
  const nodes = [...graph.nodes.values()].map((d) => ({
    group: 'nodes', data: { id: d.id, type: d.type, trust: d.trust, value: d.value, short: middle(d.value, 28) },
  }));
  const pairs = new Map();        // two lines between the same items are bent, so that both are seen
  const pair = (e) => (e.src < e.dst ? `${e.src}\n${e.dst}` : `${e.dst}\n${e.src}`);
  for (const e of graph.edges.values()) pairs.set(pair(e), (pairs.get(pair(e)) || 0) + 1);
  const edges = [...graph.edges.values()].filter((e) => graph.nodes.has(e.src) && graph.nodes.has(e.dst)).map((e) => ({
    group: 'edges', selectable: false, data: { id: e.id, source: e.src, target: e.dst, kind: e.kind, role: e.role || '', beside: pairs.get(pair(e)) > 1, human: relationLabel(e.kind, t, e.role) },
  }));
  return { nodes, edges };
}

/** Loads the drawing library. App does it in a quiet moment, so that the first graph does not wait for it. */
export async function loadDrawing() { cytoscape ||= (await import('cytoscape')).default; }

export function GraphView(props) {       // not lazy(): React shows its placeholder for at least 300 ms
  const [ready, setReady] = useState(!!cytoscape);
  const [failed, setFailed] = useState(null);
  const drawn = useMemo(() => mostConnected(props.graph), [props.graph]);
  useEffect(() => {
    let live = true;
    if (!ready) loadDrawing().then(() => { if (live) setReady(true); }).catch((e) => { if (live) setFailed(e); });
    return () => { live = false; };
  }, [ready]);
  if (failed) throw failed;
  return ready ? <GraphCanvas {...props} graph={drawn} whole={props.graph} /> : <div className="skeleton block" />;
}

/** `whole`: all loaded items, `graph`: those that are drawn. */
function GraphCanvas({ caseName, graph, whole, selected, onSelect, onOpenInspector, onPivot, reduceMotion, apiRef, positions, gone, others, modules, imported }) {
  const { t, lang } = useT();
  const host = useRef(null);
  const frame = useRef(null);           // says that it is busy: cytoscape draws again after any change of an attribute of its own box
  const cyRef = useRef(null);
  const work = useRef(null);            // the layout that is running
  const placed = useRef(new Set());     // items that have their place; the others are not shown yet
  const off = useRef(new Set());        // items that are not shown now
  const sizeNow = useRef(KEY_SIZES[0]);
  const moved = useRef(false);          // the user chose this part of the picture: do not take it away
  const keys = useRef([]);              // items whose label should stay readable, the most useful first
  const picked = useRef(null);          // the item that was selected in the picture itself
  const aim = useRef(null);             // the item the view is on its way to
  const plain = useRef(false);          // the lines have no arrow heads yet
  const now = useRef({});               // for work that ends after a later render
  const [laying, setLaying] = useState(false);
  const [hiddenTypes, setHiddenTypes] = useState(new Set());
  const [showHashes, setShowHashes] = useState(false);
  const [hiddenCount, setHiddenCount] = useState(0);
  const [find, setFind] = useState('');
  const [hit, setHit] = useState(null); // {q, i, n}: which find is shown
  const [wide] = useState(() => window.innerWidth >= 800);       // in a small window the legend would lie on the picture: closed at first
  const [line, setLine] = useState(null);       // id of the connection that is explained
  const counts = useMemo(() => {
    const c = {};
    for (const n of whole.nodes.values()) c[n.type] = (c[n.type] || 0) + 1;
    return c;
  }, [whole]);
  const hashes = useMemo(() => fileHashes(graph), [graph]);
  now.current = { selected, reduceMotion, hiddenTypes, showHashes, hashes };

  useEffect(() => {
    const cy = cytoscape({
      container: host.current, style: graphStyle(), minZoom: 0.05, maxZoom: 4,
      boxSelectionEnabled: true, selectionType: 'additive', textureOnViewport: true,
      hideEdgesOnViewport: graph.edges.size > MANY_EDGES,
    });
    cyRef.current = cy;
    cy.on('tap', (e) => setLine(e.target !== cy && e.target.isEdge() ? e.target.id() : null));
    cy.on('tap', 'node', (e) => { picked.current = e.target.id(); onSelect(e.target.id()); });
    cy.on('dbltap', 'node', (e) => onOpenInspector(e.target.id()));
    cy.on('cxttap', 'node', (e) => { picked.current = e.target.id(); onSelect(e.target.id()); onPivot(e.target.id()); });
    cy.on('tap', (e) => { if (e.target === cy) onSelect(null); });
    cy.on('mouseover', 'edge', (e) => e.target.addClass('hover'));
    cy.on('mouseout', 'edge', (e) => e.target.removeClass('hover'));
    cy.on('scrollzoom dragpan pinchzoom', () => { moved.current = true; });
    // the Details panel opens beside the picture and takes a part of it away
    let size = [cy.width(), cy.height()].join();
    cy.on('resize', () => {
      const next = [cy.width(), cy.height()].join();
      const sel = now.current.selected;
      if (next === size) return;
      size = next;
      if (!sel || !placed.current.size) return;
      if (!moved.current && picked.current !== sel) fitView();
      reveal(sel, aim.current === sel);
    });
    let settle = 0;
    cy.on('zoom', () => { clearTimeout(settle); settle = setTimeout(() => { scaleKeys(); arrows(); }, 120); });
    return () => {
      clearTimeout(settle);
      work.current?.cancel();
      work.current = null;
      cy.nodes().forEach((n) => { if (placed.current.has(n.id())) positions?.set(n.id(), { ...n.position() }); });      // back to the same picture after a tab change
      cy.destroy();
      cyRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // seen from near, the lines get their arrow heads
  function arrows() {
    const cy = cyRef.current;
    if (!cy || !plain.current || cy.zoom() < ARROWS_FROM) return;
    plain.current = false;
    cy.edges('.plain').removeClass('plain');
  }

  // labels of the most useful nodes keep a readable size however far the graph is zoomed out
  function scaleKeys(all = false) {
    const cy = cyRef.current;
    if (!cy) return;
    // around a selected item there may be many: they grow only when they could not be read otherwise
    const asDrawn = !!now.current.selected && KEY_SIZES[0] * cy.zoom() >= READABLE;
    const want = asDrawn ? 0 : 11 / cy.zoom();
    const size = KEY_SIZES.find((x) => x >= want) || KEY_SIZES.at(-1);
    if (size === sizeNow.current && all !== true) return;
    sizeNow.current = size;
    // the layout left room for labels of the usual size; larger ones are shown as far as they do not cover each other
    const boxes = keys.current.map((id) => cy.getElementById(id)).filter((n) => n.nonempty())
      .map((n) => ({ id: n.id(), ...n.position(), w: labelWidth(n.data('short')) * size / KEY_SIZES[0] }));
    const show = new Set(asDrawn ? boxes.map((b) => b.id) : labelsThatFit(boxes, size));
    cy.batch(() => {
      const mute = new Set(boxes.map((b) => b.id).filter((id) => !show.has(id)));        // no room for the large label: a small one would lie under the others
      cy.nodes('.mute').forEach((n) => { if (!mute.has(n.id())) n.removeClass('mute'); });
      mute.forEach((id) => cy.getElementById(id).addClass('mute'));
      cy.nodes('.key').forEach((n) => { if (!show.has(n.id())) { n.removeClass('key'); n.removeStyle('font-size'); } });
      show.forEach((id) => { const n = cy.getElementById(id); n.addClass('key'); if (size !== KEY_SIZES[0]) n.style('font-size', size); else n.removeStyle('font-size'); });
    });
  }
  function markKeys() {
    const cy = cyRef.current;
    if (!cy) return;
    const sel = now.current.selected;
    const n = sel ? cy.getElementById(sel) : null;
    const shown = cy.nodes().filter((x) => !off.current.has(x.id()));
    const useful = (nodes) => nodes.map((x) => [x.degree(), x.id()]).sort((a, b) => b[0] - a[0]).map(([, id]) => id);
    keys.current = n?.nonempty() ? [sel, ...useful(n.neighborhood().nodes().filter((x) => !off.current.has(x.id())))] : useful(shown).slice(0, KEY_LABELS);
    scaleKeys(true);
  }

  /** Corners of what is shown, labels included; from the places, which is cheaper than asking for every drawn part. */
  function corners() {
    const cy = cyRef.current;
    let b = null;
    cy.nodes().forEach((n) => {
      if (off.current.has(n.id())) return;
      const { x, y } = n.position();
      const w = Math.max(16, labelWidth(n.data('short')) / 2);
      b = b ? { x1: Math.min(b.x1, x - w), y1: Math.min(b.y1, y - 16), x2: Math.max(b.x2, x + w), y2: Math.max(b.y2, y + 38) }
        : { x1: x - w, y1: y - 16, x2: x + w, y2: y + 38 };
    });
    return b;
  }
  function fitView() {
    const cy = cyRef.current;
    const b = cy && corners();
    if (!b) return;
    const zoom = Math.min(1.2, Math.max(cy.minZoom(), Math.min((cy.width() - 2 * PADDING) / (b.x2 - b.x1), (cy.height() - 2 * PADDING) / (b.y2 - b.y1))));
    cy.viewport({ zoom, pan: { x: (cy.width() - zoom * (b.x1 + b.x2)) / 2, y: (cy.height() - zoom * (b.y1 + b.y2)) / 2 } });
    moved.current = false;
  }

  /** Brings an item into the picture when it is outside of it or under the legend or the toolbar; `always`: to the middle. */
  function reveal(id, always = false) {
    const cy = cyRef.current;
    const n = cy?.getElementById(id);
    if (!n?.nonempty() || off.current.has(id)) return;
    const p = n.renderedPosition();
    const box = host.current.getBoundingClientRect();
    const under = [...host.current.parentElement.querySelectorAll('.legend, .graph-toolbar')].map((x) => x.getBoundingClientRect())
      .some((r) => p.x > r.left - box.left - 24 && p.x < r.right - box.left + 24 && p.y > r.top - box.top - 36 && p.y < r.bottom - box.top + 24);
    if (!always && !under && p.x > 60 && p.y > 24 && p.x < cy.width() - 60 && p.y < cy.height() - 48) return;
    cy.stop();
    if (now.current.reduceMotion) cy.center(n); else cy.animate({ center: { eles: n } }, { duration: 180 });
  }

  // new items may land outside the picture
  function outOfView() {
    const cy = cyRef.current;
    const b = cy && corners();
    if (!b) return false;
    const z = cy.zoom();
    const p = cy.pan();
    return b.x1 * z + p.x < 0 || b.y1 * z + p.y < 0 || b.x2 * z + p.x > cy.width() || b.y2 * z + p.y > cy.height();
  }

  /** Gives every item that is to be shown a place. Items that have one keep it, unless `all`. */
  function arrange(all = false) {
    const cy = cyRef.current;
    if (!cy) return;
    if (work.current) {
      if (!all) { work.current.again = true; return; }
      work.current.cancel();
    }
    if (all) placed.current.clear();
    const want = cy.nodes().filter((n) => !isHidden(n));
    if (!want.some((n) => !placed.current.has(n.id()))) return;
    const first = placed.current.size === 0;
    const ids = new Set();
    const nodes = want.map((n) => {
      ids.add(n.id());
      return { id: n.id(), w: Math.max(36, labelWidth(n.data('short'))) + 18, h: LINE, ...(placed.current.has(n.id()) ? n.position() : {}) };
    });
    const edges = cy.edges().map((e) => ({ source: e.data('source'), target: e.data('target') })).filter((e) => ids.has(e.source) && ids.has(e.target));
    const job = startLayout(nodes, edges, { seed: 1 });
    work.current = job;
    frame.current.setAttribute('aria-busy', 'true');
    const slow = setTimeout(() => setLaying(true), 500);
    job.promise.then((places) => {
      clearTimeout(slow);
      if (work.current !== job || !cyRef.current) return;        // a newer one took over
      work.current = null;
      frame.current.removeAttribute('aria-busy');
      setLaying(false);
      if (!places) return;
      const fresh = [];
      cy.batch(() => {
        places.forEach((p, id) => {
          const n = cy.getElementById(id);
          if (n.empty()) return;
          n.position(p);
          placed.current.add(id);
          if (!first) fresh.push(n);
        });
        applyHidden(cy);
        if (!now.current.reduceMotion) fresh.forEach((n) => n.addClass('new'));
      });
      if (fresh.length) setTimeout(() => cy.batch(() => fresh.forEach((n) => n.removeClass('new'))), 2000);
      if (first || (!moved.current && outOfView())) fitView();
      highlight();                       // after the zoom is known: it decides which labels have room
      if (first && now.current.selected) reveal(now.current.selected);
      if (job.again) arrange();
    }).catch((e) => { clearTimeout(slow); if (work.current === job) { work.current = null; frame.current?.removeAttribute('aria-busy'); setLaying(false); } throw e; });
  }

  // incremental sync: existing nodes keep their places
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    const { nodes, edges } = toElements(graph, t);
    const first = cy.nodes().empty() || !!graph.reset;
    if (first) plain.current = edges.length > MANY_EDGES;
    let restored = 0;
    cy.batch(() => {
      if (graph.reset && cy.nodes().nonempty()) { cy.elements().remove(); placed.current.clear(); off.current.clear(); }
      if (cy.nodes().nonempty()) {        // an item was removed from the case
        const ids = new Set([...nodes, ...edges].map((x) => x.data.id));
        cy.elements().filter((x) => !ids.has(x.id())).forEach((x) => { placed.current.delete(x.id()); off.current.delete(x.id()); x.remove(); });
      }
      const add = [];
      for (const n of nodes) {
        if (cy.getElementById(n.data.id).nonempty()) continue;
        const was = first && positions?.get(n.data.id);
        if (was) { n.position = { ...was }; placed.current.add(n.data.id); restored += 1; }
        else { n.classes = 'off'; off.current.add(n.data.id); }       // until it has its place
        add.push(n);
      }
      for (const e of edges) {
        const known = cy.getElementById(e.data.id);
        if (known.empty()) { if (plain.current) e.classes = 'plain'; add.push(e); }
        else if (e.data.beside !== known.data('beside')) known.data('beside', e.data.beside);
      }
      cy.add(add);
      applyHidden(cy);
    });
    if (restored) { fitView(); if (now.current.selected) reveal(now.current.selected); }
    arrange();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graph]);

  // what a repeated check saw leave its source (GoneMark says so in words)
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.batch(() => { cy.elements().removeClass('gone'); Object.keys(gone || {}).forEach((id) => cy.getElementById(id).addClass('gone')); });
  }, [gone, graph]);

  useEffect(() => {
    const cy = cyRef.current;
    cy?.batch(() => cy.nodes().forEach((n) => { n.toggleClass('other', !!others?.has(n.id())); }));
  }, [others, graph]);

  // selection highlighting: neighbours 100 %, others 35 %
  function highlight() {
    const cy = cyRef.current;
    if (!cy) return;
    const sel = now.current.selected;
    cy.batch(() => {
      cy.$('.faded, .nbr').removeClass('faded nbr');
      cy.$(':selected').unselect();
      const n = sel ? cy.getElementById(sel) : null;
      if (n?.nonempty() && !off.current.has(sel)) {
        n.select();
        const hood = n.closedNeighborhood();
        cy.elements().not(hood).addClass('faded');
        hood.edges().addClass('nbr').removeClass('plain');
      }
    });
    markKeys();
  }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(highlight, [selected, graph]);
  useEffect(() => {
    const cy = cyRef.current;
    cy?.edges('.shown').removeClass('shown');
    if (line) cy?.getElementById(line).addClass('shown').removeClass('plain');
  }, [line, graph]);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { if (selected && picked.current !== selected && placed.current.size) reveal(selected); }, [selected]);
  useEffect(() => {
    cyRef.current?.edges().forEach((e) => { const human = relationLabel(e.data('kind'), t, e.data('role')); if (human !== e.data('human')) e.data('human', human); });
  }, [t]);

  function isHidden(n) {
    const c = now.current;
    return c.hiddenTypes.has(n.data('type')) || !!n.data('userHidden') || (!c.showHashes && c.hashes.has(n.id()));
  }
  function applyHidden(cy) {
    cy.batch(() => cy.nodes().forEach((n) => {
      const hide = !placed.current.has(n.id()) || isHidden(n);
      if (hide === off.current.has(n.id())) return;
      if (hide) off.current.add(n.id()); else off.current.delete(n.id());
      n.toggleClass('off', hide);
    }));
  }
  const seen = useRef(false);
  useEffect(() => {
    if (seen.current && cyRef.current) { applyHidden(cyRef.current); highlight(); arrange(); }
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
    zoom: (f) => { const cy = cyRef.current; moved.current = true; if (cy) cy.zoom({ level: cy.zoom() * f, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } }); },
    relayout: () => (work.current ? work.current.finish() : arrange(true)),
    hideSelected: () => {
      const cy = cyRef.current;
      if (!cy) return;
      cy.nodes(':selected').forEach((n) => { n.data('userHidden', true); });
      applyHidden(cy);
      setHiddenCount(cy.nodes().filter((n) => n.data('userHidden')).length);
      onSelect(null);
    },
    showHidden: () => {
      const cy = cyRef.current;
      cy?.nodes().forEach((n) => n.data('userHidden', false));
      setHiddenCount(0);
      if (cy) { applyHidden(cy); arrange(); }
    },
    focusNode: (id) => { moved.current = true; aim.current = id; setTimeout(() => { if (aim.current === id) aim.current = null; }, 1000); reveal(id, true); },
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
      if (best) { picked.current = null; onSelect(best.id()); }
    },
  };
  if (apiRef) apiRef.current = api;

  const doFind = async (e) => {
    e.preventDefault();
    const q = find.trim().toLowerCase();
    if (!q) return;
    const all = findHits(whole.nodes.values(), q);
    let far = hit?.q === q ? hit.far : [];         // found by the server, not in this window
    if (missing(whole) && hit?.q !== q) {
      try { far = (await searchItems(caseName, { q: find.trim(), limit: 50 })).rows.filter((n) => !whole.nodes.has(n.id)); }
      catch (x) { setHit({ q: '', far: [], error: problem(x, t) }); return; }
    }
    const shown = all.filter((n) => graph.nodes.has(n.id) && !off.current.has(n.id));       // one that is hidden cannot be shown in the picture
    const hits = [...(shown.length ? shown : all), ...far];
    const i = hit?.q === q && hits.length ? (hits.findIndex((n) => n.id === hit.id) + 1) % hits.length : 0;
    setHit({ q, i, n: hits.length, id: hits[i]?.id, far });
    if (hits[i]) { onSelect(hits[i].id); if (graph.nodes.has(hits[i].id)) api.focusNode(hits[i].id); }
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
    <div className="graph-view">
    {graph.nodes.size > LARGE && <div className="banner warn part-note">{whole === graph ? t('graph.large') : t('graph.cut', { n: count(graph.nodes.size, lang), total: count(whole.nodes.size, lang) })}</div>}
    <div className="graph-wrap" ref={frame}>
      <div className="graph-toolbar" role="toolbar" aria-label={t('graph.view')}>
        <button type="button" className="btn ghost icon-btn" onClick={api.fit} title={t('graph.fit')} aria-label={t('graph.fit')}>⤢</button>
        <button type="button" className="btn ghost icon-btn" onClick={() => api.zoom(1.25)} title={t('graph.zoomIn')} aria-label={t('graph.zoomIn')}>+</button>
        <button type="button" className="btn ghost icon-btn" onClick={() => api.zoom(0.8)} title={t('graph.zoomOut')} aria-label={t('graph.zoomOut')}>−</button>
        <button type="button" className="btn ghost icon-btn" onClick={api.relayout} title={t(laying ? 'graph.stopLayout' : 'graph.relayout')} aria-label={t(laying ? 'graph.stopLayout' : 'graph.relayout')}>{laying ? '■' : '↻'}</button>
        <button type="button" className="btn ghost icon-btn" onClick={api.hideSelected} title={t('graph.hide')} aria-label={t('graph.hide')}>◌</button>
        {hiddenCount > 0 && <button type="button" className="btn ghost small" onClick={api.showHidden}>{t('graph.showHidden', { n: hiddenCount })}</button>}
        <form onSubmit={doFind} className="graph-find" role="search">
          <input id="graph-find" className="input small" type="search" placeholder={t('graph.find')} aria-label={t('graph.find')}
            value={find} onChange={(e) => { setFind(e.target.value); setHit(null); }} />
          <span className="muted small" role="status">{hit && (hit.error || (hit.n ? `${t('graph.hit', { i: hit.i + 1, n: hit.n })}${!graph.nodes.has(hit.id) ? ` · ${t('graph.notDrawn')}` : ''}` : t('graph.noHit')))}</span>
        </form>
      </div>
      <div ref={host} className="graph-canvas" tabIndex={0} role="application" aria-label={t('graph.label')}
        onKeyDown={onKeyDown} />
      {empty && !graph.loading && !graph.failed && <div className="graph-empty"><EmptyState title={t('graph.empty')} /></div>}
      {!empty && (
        <details className="legend" open={wide}>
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
          {graph.edges.size > 0 && <p className="legend-hint muted">{t('line.hint')}</p>}
          {Object.keys(gone || {}).length > 0 && <p className="legend-gone">{t('gone.legend')}</p>}
          {others?.size > 0 && <p className="legend-hint muted">{t('ainote.legend')}</p>}
        </details>
      )}
      {graph.edges.has(line) && <LineCard key={line} caseName={caseName} edge={graph.edges.get(line)} modules={modules} imported={imported}
        onSelect={(id) => { setLine(null); onSelect(id); }} onClose={() => { setLine(null); host.current?.focus(); }} />}
    </div>
    </div>
  );
}

/** What the clicked line says. The graph is loaded without the details of its lines, so they are asked for here. */
function LineCard({ caseName, edge, modules, imported, onSelect, onClose }) {
  const { t, lang } = useT();
  const [st, setSt] = useState({});
  useEffect(() => {
    const ctl = new AbortController();
    server.get(path.entity(caseName, edge.src), { signal: ctl.signal })
      .then((d) => setSt({ r: (d.relations || []).find((x) => x.id === edge.id) || {} }))
      .catch((e) => { if (e.name !== 'AbortError') setSt({ error: problem(e, t) }); });
    return () => ctl.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [caseName, edge]);
  const end = (id) => <EntityChip type={id.split(':')[0]} value={id.slice(id.indexOf(':') + 1)} max={30} onClick={() => onSelect(id)} />;
  return (
    <section className="line-card" aria-label={t('line.title')} onKeyDown={(e) => { if (e.key === 'Escape') { e.stopPropagation(); onClose(); } }}>
      <div className="line-head"><strong>{t('line.title')}</strong>
        <button type="button" className="btn ghost icon-btn" aria-label={t('common.close')} onClick={onClose}>×</button></div>
      <div>{end(edge.src)}</div>
      <p className="line-kind"><span aria-hidden="true">↓</span> {relationLabel(edge.kind, t, edge.role)} {st.r && <Certainty r={st.r} />}</p>
      <div>{end(edge.dst)}</div>
      <div role="status">
        {st.r && <CertaintyNotes rels={[st.r]} imported={imported} />}
        {st.r?.source && <p className="muted small">{t('line.foundBy', { source: visible(moduleTitle(st.r.source, lang, modules)) })}</p>}
        {st.error && <p className="inline-error small">{st.error}</p>}
      </div>
    </section>
  );
}

export const ROWS = 2000;
/** What the filter finds in the whole case, while not all of it is in this window: {rows, total, error}, or null. */
function useSearch(caseName, on, q, type, graph) {
  const { t } = useT();
  const [st, setSt] = useState(null);
  useEffect(() => {
    if (!on || !(q || type)) { setSt(null); return undefined; }
    const ctl = new AbortController();
    const id = setTimeout(() => searchItems(caseName, { q, type, limit: ROWS }, { signal: ctl.signal })
      .then(setSt).catch((e) => { if (e.name !== 'AbortError') setSt({ rows: [], total: 0, error: problem(e, t) }); }), 300);
    return () => { clearTimeout(id); ctl.abort(); };
  }, [caseName, on, q, type, graph, t]);
  return st;
}

export function TableView({ caseName, graph, selected, onSelect, modules, tz, gone, others, type = '', setType, imported }) {
  const { t, lang } = useT();
  const [q, setQ] = useState('');
  const [sort, setSort] = useState(['type', 1]);
  const part = missing(graph) > 0;
  const types = (part ? [...ENTITY_TYPES] : [...new Set([...graph.nodes.values()].map((n) => n.type))]).sort((a, b) => typeLabel(a, lang).localeCompare(typeLabel(b, lang)));
  const only = types.includes(type) ? type : '';
  const far = useSearch(caseName, part, q.trim(), only, graph);
  const all = (far ? [...far.rows] : [...graph.nodes.values()]).filter((n) => !only || n.type === only)
    .filter((n) => far || !q || String(n.value).toLowerCase().includes(q.toLowerCase()) || n.type.includes(q.toLowerCase()))
    .sort((a, b) => {
      const [k, dir] = sort;
      const av = a[k] ?? '';
      const bv = b[k] ?? '';
      return (av > bv ? 1 : av < bv ? -1 : 0) * dir;
    });
  const rows = all.slice(0, ROWS);
  const total = far ? Math.max(far.total, all.length) : only || q ? all.length : Math.max(graph.total || 0, all.length);
  const th = (k, label, cls) => (
    <th scope="col" className={cls} aria-sort={sort[0] === k ? (sort[1] > 0 ? 'ascending' : 'descending') : 'none'}>
      <button type="button" className="th-btn" onClick={() => setSort([k, sort[0] === k ? -sort[1] : 1])}>{label}</button>
    </th>
  );
  return (
    <div className="table-wrap">
      <div className="table-tools"><input id="table-find" type="search" className="input search" placeholder={t('table.filter')} aria-label={t('table.filter')}
        value={q} onChange={(e) => setQ(e.target.value)} />
        {setType && types.length > 1 && <select className="input" aria-label={t('table.type')} value={only} onChange={(e) => setType(e.target.value)}>
          <option value="">{t('table.allTypes')}</option>
          {types.map((x) => <option key={x} value={x}>{typeLabel(x, lang)}</option>)}</select>}
        {total > 0 && <span className={total > rows.length ? 'warn-text small' : 'muted small'} role="status">
          {total > rows.length ? t('table.cut', { n: count(rows.length, lang), total: count(total, lang) }) : t('table.shown', { n: count(rows.length, lang) })}</span>}</div>
      {far?.error && <p className="inline-error" role="alert">{t('table.failed')} {far.error}</p>}
      {rows.length === 0 ? !graph.loading && !graph.failed && !far?.error && <p className="muted">{t(graph.nodes.size ? 'table.noMatch' : 'table.empty')}</p> : (
        <table className="data-table">
          <thead><tr>{th('type', t('table.type'))}{th('value', t('table.value'))}<th scope="col" className="opt">{t('table.sources')}</th>
            {th('trust', t('table.trust'))}{th('last_seen', t('table.lastSeen'), 'opt')}</tr></thead>
          <tbody>
            {rows.map((n) => (
              <tr key={n.id} className={selected === n.id ? 'selected' : ''} aria-selected={selected === n.id}
                onClick={(e) => { if (!e.target.closest('button') && !String(window.getSelection())) onSelect(n.id); }}>
                <td><EntityIcon type={n.type} size={14} /> {typeLabel(n.type, lang)}</td>
                <td><button type="button" className={`link-btn ${MONO_TYPES.has(n.type) ? 'mono' : ''}`}
                  onClick={() => onSelect(n.id)}>{middle(n.value, 64)}</button>
                  {gone?.[n.id] && <div><GoneMark gone={gone[n.id]} modules={modules} tz={tz} /></div>}
                  {others?.has(n.id) && <div><span className="said said-someone_else">{t('ainote.elseTag')}</span></div>}</td>
                <td className="muted opt">{(n.sources || []).filter((m) => m !== 'input').map((m) => moduleTitle(m, lang, modules)).join(', ')}</td>
                <td><TrustBadge trust={n.trust} theirs={cameAlong(n, imported)} /></td>
                <td className="muted nowrap opt">{formatTs(n.last_seen, tz)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
