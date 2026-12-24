// Case history as one row per run (ux 22), from the runs table and the event timeline.

/** Newest first: {kind:'run', run, modules:[{module, state, message, code}]} and {kind:'note', ...}. */
export function historyItems(runs, timeline) {
  const byRun = new Map();
  for (const r of runs || []) byRun.set(r.id, { kind: 'run', ts: r.started, run: r, modules: [] });
  const items = [...byRun.values()];
  for (const ev of timeline || []) {
    if (ev.kind === 'note') { items.push(ev); continue; }
    const row = byRun.get(ev.run_id);
    if (!row || !String(ev.kind).startsWith('module.')) continue;
    let m = row.modules.find((x) => x.module === ev.module);
    if (!m) { m = { module: ev.module, state: 'start' }; row.modules.push(m); }
    m.state = ev.kind.slice(7);
    if (ev.message) m.message = ev.message;
    if (ev.code) m.code = ev.code;
    if (Array.isArray(ev.notes)) m.notes = ev.notes;
  }
  // what each check came to is stored with the run
  for (const row of byRun.values()) {
    for (const r of Array.isArray(row.run.results) ? row.run.results : []) {
      const m = row.modules.find((x) => x.module === r?.module);
      if (m) Object.assign(m, { notes: r.notes, outcome: r.outcome });
    }
  }
  return items.sort((a, b) => (b.ts || 0) - (a.ts || 0));
}

export function groupByDay(items, dayOf) {
  const days = [];
  for (const it of items) {
    const day = dayOf(it.ts);
    if (days.at(-1)?.day !== day) days.push({ day, items: [] });
    days.at(-1).items.push(it);
  }
  return days;
}

export function duration(run, t) {
  if (!run.started || !run.finished) return '';
  const s = Math.max(0, Math.round(run.finished - run.started));
  return s < 60 ? t('log.seconds', { n: s }) : t('log.minutes', { m: Math.floor(s / 60), s: s % 60 });
}
