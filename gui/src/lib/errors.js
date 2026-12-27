// What went wrong, in our words where there are some; the rest is the text of the server, made visible.
import { visible } from './safe.js';

const WHY = { 404: 'gone', 409: 'damaged', 413: 'refused', 422: 'refused', 503: 'busy', 507: 'space' };
/** Why the server did not do it: the end of a key `why.*`. No status: it did not answer at all. */
export const reason = (e) => (e?.status === undefined ? 'noAnswer' : e.code === 'mask_timeout' ? 'mask' : e.code === 'case_unavailable' ? 'unavailable' : WHY[e.status] || 'other');

/** The same for any request, where a status can stand for several things: only what is certain is said in our words. */
export function problem(e, t) {
  if (e?.name === 'TypeError') return t('why.noAnswer');       // fetch without an answer; other errors without a status are sentences of ours
  if (e.code === 'run_active') return t('why.running');
  if (e.code === 'case_unavailable') return t('why.unavailable');
  if (e.status === 507 || e.code === 'no_space') return t('why.space');
  if (/^the database of this case is damaged/.test(e.message)) return t('why.damaged');
  if (/^the case is busy/.test(e.message)) return t('why.busy');
  return visible(e.message);
}
