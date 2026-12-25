// The task groups of the tools page (contract G2). The server sorts the external tools; our own checks
// belong to the groups of what they take in.
import { typeLabel } from './visual.js';

export const GROUPS = ['photo', 'map', 'people', 'domain', 'company', 'contact', 'crypto', 'archive', 'transport', 'other'];
export const KINDS = ['web', 'github', 'extension', 'bot', 'other'];

const OF_TYPE = { image: 'photo', file: 'photo', geo: 'map', username: 'people', person: 'people', account: 'people', domain: 'domain', url: 'domain',
  ip: 'domain', netblock: 'domain', asn: 'domain', certificate: 'domain', technology: 'domain', organization: 'company', phone: 'contact', email: 'contact',
  crypto_address: 'crypto', aircraft: 'transport', vessel: 'transport', hash: 'other', keyword: 'other' };
const ARCHIVE = ['infra.wayback', 'infra.waymore', 'media.field_links'];

export const groupsOf = (m) => new Set([...(m.input_types || []).map((x) => OF_TYPE[x] || 'other'), ...(ARCHIVE.includes(m.name) ? ['archive'] : [])]);

/** Our checks for a group and a search text: every word is somewhere, in either language, or the check takes one of `types`,
 *  what the server says the words are about (docs/contracts/catalog.md). What can run comes first, then what fits best;
 *  a check for this type alone fits better than one for many. */
export function ownTools(modules, group, q, lang, types = []) {
  const words = String(q || '').toLowerCase().split(/\s+/).filter(Boolean);
  const text = (m) => [m.name, m.title, m.title_ko, m.description, m.description_ko, ...(m.input_types || []).flatMap((x) => [typeLabel(x, 'en'), typeLabel(x, 'ko')])]
    .join(' ').toLowerCase();
  const title = (m) => String((lang === 'ko' && m.title_ko) || m.title || m.name);
  const rank = (m) => { const at = types.findIndex((x) => (m.input_types || []).includes(x)); return at < 0 ? types.length : at; };
  const first = (m) => Math.min(...[...groupsOf(m)].map((g) => GROUPS.indexOf(g)));
  return (modules || []).filter((m) => (!group || groupsOf(m).has(group)) && (rank(m) < types.length || words.every((w) => text(m).includes(w))))
    .sort((a, b) => (b.available - a.available) || rank(a) - rank(b)
      || (types.length ? a.input_types.length - b.input_types.length : 0) || first(a) - first(b) || title(a).localeCompare(title(b), lang));
}
