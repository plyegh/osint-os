// How sure a connection between two profiles is (person modules write `certainty`). The value is UNTRUSTED: only these two have words.
const KNOWN = ['both_ways', 'one_way'];

/** 'both_ways' (each side names the other), 'one_way' (only one does), or ''. */
export const certaintyOf = (r) => KNOWN.find((x) => x === r?.attrs?.certainty) || '';
/** Those among `rels`, the surest first. */
export const certainties = (rels) => KNOWN.filter((x) => rels.some((r) => certaintyOf(r) === x));
