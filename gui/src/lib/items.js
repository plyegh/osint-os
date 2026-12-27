// The items of a case for graph, map and table (contract 1.0.0, E1): read in parts, and what is left out is said.
import { api, path } from './api.js';

export const PART = 10_000;        // most the server gives at once
export const MOST = 50_000;

/** {items, total}. `wanted()` turns false when another case is opened: null then. */
export async function loadItems(caseName, wanted = () => true) {
  const url = path.entities(caseName);
  let part = await api.get(`${url}?limit=${PART}`);
  const items = part;
  if (part.length < PART) return { items, total: items.length };
  const { total } = await api.get(path.countEntities(caseName));
  while (part.length === PART && items.length < MOST) {
    if (!wanted()) return null;
    part = await api.get(`${url}?limit=${PART}&offset=${items.length}`);
    items.push(...part);
  }
  return { items, total: Math.max(total, items.length) };
}

/** Number of items that are in the case but not in this window. */
export const missing = (graph) => Math.max(0, (graph.total || 0) - graph.nodes.size);

/** Ask the whole case: {rows, total}. */
export async function searchItems(caseName, { q = '', type = '', limit }, opts) {
  const ask = new URLSearchParams({ ...(q && { q }), ...(type && { type }) });
  const [rows, { total }] = await Promise.all([
    api.get(`${path.entities(caseName)}?${ask}&limit=${limit}`, opts), api.get(`${path.countEntities(caseName)}?${ask}`, opts)]);
  return { rows, total: Math.max(total, rows.length) };
}
