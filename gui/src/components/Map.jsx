import { useEffect, useMemo, useRef, useState } from 'react';
import { fileDate } from '../lib/attrs.js';
import { apartScale, bounds, cluster, fitView, OUTLINE_SCALE, outlineVeil, places, scaleBar, separable, worldView, zoomAt, clampView } from '../lib/geo.js';
import { useT } from '../lib/i18n.js';
import { inputName } from '../lib/run.js';
import { middle, visible } from '../lib/safe.js';
import { EmptyState, EntityIcon } from './common.jsx';

const SHOWN = 200;            // rows of the list; the rest is reached with the filter
const AROUND = 0.25;          // "Show on map": about a country around the place
const NOTHING = { land: '', borders: '', disputed: '' };

/** What is at a place, in the words the investigator knows: its name, or what it belongs to. */
function title(p) {
  if (p.name) return middle(p.name, 60);
  return p.of.length ? middle(inputName(p.of[0].value), 60) + (p.of.length > 1 ? ` +${p.of.length - 1}` : '') : visible(p.value);
}
const words = (p) => [p.value, p.name, ...p.of.map((n) => n.value)].join(' ').toLowerCase();

/** The places of the case on outlines that are part of the app; no request leaves this computer (contract E5). */
export function MapView({ graph, selected, onSelect, aim = null }) {
  const { t } = useT();
  const all = useMemo(() => places(graph).sort((a, b) => title(a).localeCompare(title(b), undefined, { numeric: true })), [graph]);
  const [world, setWorld] = useState(NOTHING);
  const [size, setSize] = useState({ w: 800, h: 500 });
  const [view, setView] = useState(null);           // null: all places in view, also when new ones come in
  const [q, setQ] = useState('');
  const [only, setOnly] = useState(null);           // ids of a marker whose places lie too close together
  const host = useRef(null);
  const drag = useRef(null);
  const listRef = useRef(null);

  useEffect(() => {
    let live = true;
    import('../map/world.json').then((m) => { if (live) setWorld(m.default); }).catch(() => {});
    return () => { live = false; };
  }, []);
  const needle = q.trim().toLowerCase();
  // the map shows the places that the list holds
  const listed = useMemo(() => all.filter((p) => (!only || only.has(p.id)) && (!needle || words(p).includes(needle))), [all, only, needle]);
  const real = listed.filter((p) => !p.suspect);      // 0,0 of a device without a position would stretch the picture
  const v = clampView(view || fitView(real.length ? real : listed.length ? listed : all, size), size);
  const now = useRef(null);
  now.current = { v, size };
  const zoom = (f, x, y) => setView(zoomAt(now.current.v, now.current.size, f, x, y));
  useEffect(() => {
    const el = host.current;
    if (!el) return undefined;
    const measure = () => { if (el.clientWidth && el.clientHeight) setSize({ w: el.clientWidth, h: el.clientHeight }); };
    measure();
    const seen = typeof ResizeObserver === 'function' ? new ResizeObserver(measure) : null;
    seen?.observe(el);
    const onWheel = (e) => {            // not through React: its wheel listener cannot stop the page from scrolling
      e.preventDefault();
      const r = el.getBoundingClientRect();
      zoom(Math.exp(-Math.max(-240, Math.min(240, e.deltaY)) / 300), e.clientX - r.left, e.clientY - r.top);
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => { seen?.disconnect(); el.removeEventListener('wheel', onWheel); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [all.length > 0]);

  const markers = useMemo(() => cluster(listed, v.k), [listed, v.k]);
  // a place chosen in the list, the table or the graph is brought into view, near enough to have its own marker
  const first = useRef(true);
  useEffect(() => {
    const p = all.find((x) => x.id === selected);
    const opened = first.current;
    first.current = false;
    if (!p || opened) return;
    const { v: cur, size: s } = now.current;
    const shared = markers.some((m) => m.items.length > 1 && m.items.includes(p));
    const k = shared ? Math.max(cur.k, apartScale(p, listed) ?? OUTLINE_SCALE) : cur.k;
    if (k > cur.k) { setView(clampView({ x: p.x, y: p.y, k }, s)); return; }
    const [px, py] = [(p.x - cur.x) * cur.k + s.w / 2, (p.y - cur.y) * cur.k + s.h / 2];
    if (px < 24 || py < 24 || px > s.w - 24 || py > s.h - 24) setView(clampView({ ...cur, x: p.x, y: p.y }, s));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected]);

  // "Show on map": the place comes to the middle, near enough to see what is around it
  useEffect(() => {
    const p = aim && all.find((x) => x.id === aim.id);
    if (!p) return;
    setOnly(null);
    setQ('');
    setView(clampView({ x: p.x, y: p.y, k: Math.max(AROUND, apartScale(p, all) ?? OUTLINE_SCALE) }, now.current.size));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [aim]);

  if (!all.length) return <div className="map-empty"><EmptyState title={t('map.empty')} hint={t('map.emptyHint')} /></div>;

  const showAll = () => { setOnly(null); setQ(''); setView(null); };
  const openMarker = (m) => {
    if (m.items.length === 1) { onSelect(m.items[0].id); return; }
    if (separable(m.items)) {
      const b = bounds(m.items);
      setView(fitView(m.items, size, Math.min(24, Math.max(b.x1 - b.x0, b.y1 - b.y0) / 100)));
      return;
    }
    setQ('');
    setOnly(new Set(m.items.map((p) => p.id)));
    setTimeout(() => listRef.current?.querySelector('button')?.focus(), 0);
  };
  const onKeyDown = (e) => {
    if (e.ctrlKey || e.altKey || e.metaKey) return;
    const move = { ArrowLeft: [-80, 0], ArrowRight: [80, 0], ArrowUp: [0, -80], ArrowDown: [0, 80] }[e.key];
    if (move) setView(clampView({ ...v, x: v.x + move[0] / v.k, y: v.y + move[1] / v.k }, size));
    else if (e.key === '+' || e.key === '=') zoom(1.5);
    else if (e.key === '-') zoom(1 / 1.5);
    else if (e.key === 'f' || e.key === 'F') showAll();
    else if (e.key === '0') setView(worldView(size));
    else return;
    e.preventDefault();
  };
  const onPointerDown = (e) => { if (e.button === 0) drag.current = { x: e.clientX, y: e.clientY, from: v, moved: false }; };
  const onPointerMove = (e) => {
    const d = drag.current;
    if (!d) return;
    const [dx, dy] = [e.clientX - d.x, e.clientY - d.y];
    if (!d.moved && Math.hypot(dx, dy) < 4) return;
    if (!d.moved) { d.moved = true; host.current.setPointerCapture?.(e.pointerId); }
    setView(clampView({ ...d.from, x: d.from.x - dx / d.from.k, y: d.from.y - dy / d.from.k }, size));
  };
  const endDrag = () => { drag.current = null; };
  const at = (p) => `translate(${((p.x - v.x) * v.k + size.w / 2).toFixed(1)} ${((p.y - v.y) * v.k + size.h / 2).toFixed(1)})`;
  const inView = (p) => Math.abs(p.x - v.x) * v.k < size.w / 2 + 40 && Math.abs(p.y - v.y) * v.k < size.h / 2 + 40;
  const bar = scaleBar(v, size);
  const veil = outlineVeil(v.k);

  return (
    <div className="map-wrap">
      <div className="map-main">
        <div className="map-toolbar" role="toolbar" aria-label={t('map.view')}>
          <button type="button" className="btn ghost icon-btn" onClick={() => zoom(1.5)} title={`${t('map.zoomIn')} (+)`} aria-label={t('map.zoomIn')}>+</button>
          <button type="button" className="btn ghost icon-btn" onClick={() => zoom(1 / 1.5)} title={`${t('map.zoomOut')} (−)`} aria-label={t('map.zoomOut')}>−</button>
          <button type="button" className="btn ghost small" onClick={showAll} aria-keyshortcuts="F" title={all.some((p) => p.suspect) ? t('map.fitHint') : undefined}>{t('map.fit')}</button>
          <button type="button" className="btn ghost small" onClick={() => setView(worldView(size))} aria-keyshortcuts="0">{t('map.world')}</button>
        </div>
        <div ref={host} className="map-canvas" tabIndex={0} role="application" aria-label={t('map.label', { n: all.length })} onKeyDown={onKeyDown}
          onPointerDown={onPointerDown} onPointerMove={onPointerMove} onPointerUp={endDrag} onPointerCancel={endDrag}>
          <svg width={size.w} height={size.h} aria-hidden="true">
            <g transform={`translate(${size.w / 2 - v.x * v.k} ${size.h / 2 - v.y * v.k}) scale(${v.k})`}>
              <path className="map-land" d={world.land} />
              <path className="map-border" d={world.borders} />
              <path className="map-border disputed" d={world.disputed} />
            </g>
            {veil > 0 && <rect className="map-veil" width={size.w} height={size.h} opacity={veil} />}
            {[...markers].filter(inView).sort((a, b) => a.y - b.y).map((m) => {
              const n = m.items.length;
              const on = m.items.some((p) => p.id === selected);
              return (
                <g key={m.items[0].id} className={`map-mark ${on ? 'on' : ''}`} transform={at(m)} onClick={() => openMarker(m)}>
                  <title>{n > 1 ? t('map.many', { n }) : title(m.items[0])}</title>
                  <circle r="16" className="map-hit" />
                  {on && <circle r={n > 1 ? 17 : 12} className="map-ring" />}
                  <circle r={n > 1 ? 13 : 8} className="map-dot" />
                  {n > 1 && <text textAnchor="middle" dy="0.36em">{n > 999 ? '999+' : n}</text>}
                </g>
              );
            })}
          </svg>
          {bar && <span className="map-scale" style={{ width: bar.px }} title={t('map.scaleHint')}>{bar.label}</span>}
          {veil === 1 && <p className="map-deep small">{t('map.deep')}</p>}
        </div>
        <details className="map-note small"><summary>{t('map.note')}</summary><p className="muted">{t('map.about')}</p></details>
      </div>
      <section className="map-list" aria-label={t('map.places', { n: all.length })}>
        <h2 aria-live="polite">{listed.length < all.length ? t('map.some', { n: listed.length, all: all.length }) : t('map.places', { n: all.length })}</h2>
        {only && <p className="small">{t('map.tooClose')}</p>}
        {only && <button type="button" className="btn secondary small" onClick={() => setOnly(null)}>{t('map.showAll')}</button>}
        <input id="map-find" type="search" className="input" placeholder={t('map.filter')} aria-label={t('map.filter')} value={q} onChange={(e) => { setQ(e.target.value); setOnly(null); setView(null); }} />
        <ul className="plain" ref={listRef}>
          {listed.slice(0, SHOWN).map((p) => {
            const name = title(p);
            return (
              <li key={p.id}><button type="button" className={`map-row ${p.id === selected ? 'on' : ''}`} aria-pressed={p.id === selected} onClick={() => onSelect(p.id)}>
                <EntityIcon type={(!p.name && p.of[0]?.type) || 'geo'} size={16} />
                <span className="map-row-text"><span>{name}</span>
                  <span className="muted small">{[name === visible(p.value) ? '' : visible(p.value), p.time && `${fileDate(p.time) || visible(p.time)}`].filter(Boolean).join(' · ')}</span>
                  {p.suspect && <span className="warn-text small">{t('map.suspect')}</span>}</span>
              </button></li>
            );
          })}
        </ul>
        {!listed.length && <p className="muted">{t('map.noMatch')}</p>}
        {listed.length > SHOWN && <p className="muted small">{t('map.more', { n: listed.length - SHOWN })}</p>}
      </section>
    </div>
  );
}
