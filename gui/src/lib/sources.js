// Source check (contract S1): what the page makes of the rows of the engine. Texts in them are UNTRUSTED.

export const SOURCE_STATES = ['changed', 'unreachable', 'limited', 'needs_key', 'works', 'skipped'];      // problems first
const BAD = ['changed', 'unreachable', 'limited'];
// codes of core/sources.py with words of ours in `sc.why.<code>`
const WHY = ['touches_target', 'asks_target_dns', 'large_tool', 'no_question', 'no_dns_in_tor', 'needs_key', 'offline', 'timeout', 'no_dns_answer',
  'server_error', 'rate_limited', 'refused', 'changed_form', 'moved', 'no_result'];

/** One of SOURCE_STATES, or 'none' for a source that was never asked. */
export const sourceState = (s) => (SOURCE_STATES.includes(s?.state) ? s.state : 'none');
export const sourceWhy = (s) => (WHY.includes(s?.code) ? s.code : '');

/** {asked, bad, offline, skipped, never}: what a person has to look at comes first. */
export function groupSources(sources) {
  const all = (Array.isArray(sources) ? sources : []).filter((s) => s && typeof s.name === 'string');
  const rank = (s) => SOURCE_STATES.indexOf(sourceState(s));
  const asked = all.filter((s) => !['skipped', 'none'].includes(sourceState(s))).sort((a, b) => rank(a) - rank(b));
  const bad = asked.filter((s) => BAD.includes(s.state));
  const never = all.filter((s) => sourceState(s) === 'none');
  // nothing answers: this computer, not the sources. Only when all of them were asked
  const offline = !never.length && bad.length > 2 && !asked.some((s) => s.state === 'works') && bad.every((s) => ['offline', 'timeout', 'no_dns_answer'].includes(s.code));
  return { asked, bad, offline, skipped: all.filter((s) => sourceState(s) === 'skipped'), never };
}

/** Of a check that did not get to its end: {n, total, bad} with `n` = sources that got their question, `bad` = those with a problem; null when all had their turn. */
export function stoppedAt(run, sources) {
  if (!run?.names.length || run.names.every((x) => run.done.includes(x))) return null;
  const { asked, bad } = groupSources((sources || []).filter((s) => run.done.includes(s.name)));
  return { n: asked.filter((s) => s.code !== 'needs_key').length, bad: bad.length, total: run.names.length };
}

/** An event of the check as {kind, names} or {kind, row}; null for anything else. */
export function checkEvent(text) {
  let ev;
  try { ev = JSON.parse(text); } catch { return null; }
  const d = ev?.data && typeof ev.data === 'object' ? ev.data : {};
  if (ev?.kind === 'sources_started') return { kind: ev.kind, names: (Array.isArray(d.names) ? d.names : []).map(String) };
  if (ev?.kind === 'source_checked' && typeof (d.name ?? ev.module) === 'string') return { kind: ev.kind, row: { ...d, name: d.name ?? ev.module } };
  return ev?.kind === 'sources_finished' ? { kind: ev.kind } : null;
}

export function applyChecked(data, row) {
  if (!data) return data;
  const known = data.sources.some((s) => s.name === row.name);
  return { ...data, checked_at: Math.max(data.checked_at || 0, row.at || 0) || null,
    sources: known ? data.sources.map((s) => (s.name === row.name ? { ...s, ...row } : s)) : [...data.sources, row] };
}
