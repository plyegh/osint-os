// State of one followed run, built from its events (docs/contracts/api.md, contract C1/C4).

export const newRun = (caseName, runId, started = Date.now() / 1000) => ({
  run_id: runId, case: caseName, started, input: '', entity: null, active: [], modules_total: 0, modules_done: 0,
  errors: 0, codes: {}, found: [], done: false, status: 'running',
});

/** Pure reducer: `run` + one RunEvent -> next `run`. */
export function reduceRun(run, ev) {
  const d = ev.data || {};
  switch (ev.kind) {
    case 'started':
      return { ...run, started: ev.ts || run.started, input: String(d.input || ''), entity: d.entity || null,
        modules_total: (d.modules || []).length };
    case 'module_started':
      return { ...run, active: [...run.active, ev.module] };
    case 'module_finished':
    case 'module_error': {
      const x = { ...run, active: run.active.filter((m) => m !== ev.module), modules_done: run.modules_done + 1 };
      if (ev.kind === 'module_finished') return x;
      const code = errorCode(d.code);
      return { ...x, errors: run.errors + 1, codes: { ...run.codes, [code]: (run.codes[code] || 0) + 1 } };
    }
    case 'entity':      // what a run found: distinct items other than its own input
      return !d.id || d.id === run.entity?.id || run.found.includes(d.id) ? run : { ...run, found: [...run.found, d.id] };
    case 'finished':
      return { ...run, status: d.status || run.status };
    case 'run_error':
      return { ...run, status: 'error', message: String(d.message || '') };
    default:
      return run;
  }
}

const CODES = ['error', 'offline', 'blocked', 'rate_limited', 'timeout', 'needs_key', 'not_installed', 'bad_input'];
export const errorCode = (code) => (CODES.includes(code) ? code : 'error');

/**
 * What the investigator must know about an ended run: 'nothing_to_run', 'offline' (nothing was
 * collected), 'offline_partly', 'failed', or null when a short message is enough.
 */
export function runNotice(run) {
  if (run.status === 'nothing_to_run') return 'nothing_to_run';
  if (run.status === 'cancelled') return null;
  if (run.codes.offline) return run.codes.offline >= run.modules_total && !run.found.length ? 'offline' : 'offline_partly';
  return run.status === 'error' ? 'failed' : null;
}

export function elapsed(seconds) {
  const s = Math.max(0, Math.floor(Number(seconds) || 0));
  const pad = (n) => String(n).padStart(2, '0');
  return s < 3600 ? `${Math.floor(s / 60)}:${pad(s % 60)}`
    : `${Math.floor(s / 3600)}:${pad(Math.floor((s % 3600) / 60))}:${pad(s % 60)}`;
}

/** Last part of a path-like run input: the name of an added file, not where it is stored. */
export function inputName(input) {
  const s = String(input || '');
  return /^(\/|~\/|\.{1,2}\/|file:)/.test(s) ? s.split('/').pop() || s : s;
}

const IMAGE = /\.(jpe?g|png|gif|webp|tiff?|heic|heif|bmp|avif)$/i;
/** Type of an explicit local path, or null (same syntax as core/case.py). */
export function localPathType(text) {
  if (!/^(\/|~\/|\.{1,2}\/|file:)/.test(text)) return null;
  return IMAGE.test(text) ? 'image' : 'file';
}

/** One result for the runs of a queue (added files, retries). A skipped run is not a stopped queue. */
export function mergeRuns(runs) {
  const codes = {};
  for (const r of runs) for (const [k, n] of Object.entries(r.codes)) codes[k] = (codes[k] || 0) + n;
  const sum = (k) => runs.reduce((n, r) => n + r[k], 0);
  const has = (s) => runs.find((r) => r.status === s);
  return { ...runs.at(-1), codes, modules_total: sum('modules_total'), errors: sum('errors'),
    found: [...new Set(runs.flatMap((r) => r.found))],
    status: has('error') ? 'error' : runs.at(-1).status === 'cancelled' ? 'cancelled' : runs.every((r) => r.status === 'nothing_to_run') ? 'nothing_to_run' : 'ok',
    message: has('error')?.message };
}
