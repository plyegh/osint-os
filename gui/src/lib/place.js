// The place in the address (contract G4): '#/<page>[/<sub>][?case=..&view=..&item=..]'. After a crash the shell
// opens it again. It is untrusted: it selects things that exist, it never starts anything.
export const PAGE_IDS = ['start', 'cases', 'investigate', 'guides', 'tools', 'evidence', 'timeline', 'reports', 'settings'];
export const VIEW_IDS = ['findings', 'graph', 'map', 'table', 'log'];
const CASE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SUB = /^[\w-]{1,64}$/;
const MAX_ITEM = 1500;             // a longer one is left out, the address stays usable

/** `route` '' = nothing asked for: the case list, or the start page while there are no cases. */
export function parsePlace(hash) {
  const [way, query = ''] = String(hash || '').replace(/^#/, '').split(/\?(.*)/s);
  const none = { route: '', sub: '', case: null, view: null, item: null };
  if (!way) return none;
  const [, route = '', sub = ''] = way.split('/');
  const q = new URLSearchParams(query);
  const item = q.get('item') || '';
  return {
    route: PAGE_IDS.includes(route) ? route : 'cases',
    sub: SUB.test(sub) ? sub : '',
    case: CASE.test(q.get('case') || '') ? q.get('case') : null,
    view: VIEW_IDS.includes(q.get('view')) ? q.get('view') : null,
    item: item && item.length <= MAX_ITEM ? item : null,
  };
}

export function placeHash({ route, sub = '', case: name, view, item }) {
  const q = [['case', name], ['view', name && view], ['item', name && item && String(item).length <= MAX_ITEM && item]]
    .filter(([, v]) => v).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('&');
  return `#/${route}${sub ? `/${encodeURIComponent(sub)}` : ''}${q ? `?${q}` : ''}`;
}
