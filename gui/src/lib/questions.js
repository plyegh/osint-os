// Prepared questions for an AI, at most three at once: those that fit the chosen item, else those that fit what the case holds.
// Claude Code has the same ones as commands (tools/osint_os/ai/questions.py). What a question names is UNTRUSTED text unless the investigator
// entered it: it is only filled in for the chosen item, or for the one item of that kind that they entered, and they see it before they send it.
import { hasInvisible } from './safe.js';

const MOST = 3;
const LONGEST = 200;
/** kind -> the types that it can be about, in the order in which they are offered. */
const ABOUT = {
  picture: ['image'],
  site: ['domain', 'url', 'organization'],
  username: ['username', 'account'],
  claim: ['url', 'keyword'],
  footprint: ['username', 'email'],
};
const KINDS = Object.keys(ABOUT);
const EMPTY_CASE = ['site', 'claim', 'username'];
const fits = (kind, node) => ABOUT[kind].includes(node?.type);
const mine = (node) => node?.trust === 'analyst';

/** Types whose value is free text: a page can write a sentence there that reads like an order to an AI. */
const FREE = ['organization', 'keyword', 'image'];
const PLAIN = /^[\p{L}\p{N}](?:[\p{L}\p{N}\p{M} ._&-]{0,58}[\p{L}\p{N}\p{M}._&-])?$/u;
/** Claude Code reads the file behind "@": never at the beginning of a word, never before a path. */
const FILE_MENTION = /(?:^|\s)@|@["'~./\\]/;

/** {value}: the id of a picture, the value of anything else; '' when it is not fit for one line of text. `strange`: free text that the
 *  investigator did not enter; the question says so. */
function named(kind, node) {
  const said = String(node.value ?? '').trim();
  const v = kind === 'picture' ? String(node.id ?? '').trim() : said;
  const strange = !mine(node) && FREE.includes(node.type);
  const bad = v.length > LONGEST || /[\r\n\t]/.test(v) || hasInvisible(v) || /\p{Default_Ignorable_Code_Point}/u.test(v) || FILE_MENTION.test(v)
    || (strange ? !PLAIN.test(said) || (kind === 'picture' && v !== `image:${said}`) : !mine(node) && /\s/.test(v));
  return bad ? { value: '' } : { value: v, ...(strange ? { strange } : {}) };
}

/** [{kind, value, strange?}]; `value` is '' when the investigator has to say what it is about. */
export function questionsFor(nodes, chosenId) {
  const chosen = nodes.get(chosenId);
  const all = [...nodes.values()];
  // "I am the person behind it": only about what the investigator entered, and they write the name themselves
  const may = (kind, node) => fits(kind, node) && (kind !== 'footprint' || mine(node));
  let kinds = KINDS.filter((k) => may(k, chosen));
  if (!kinds.length) kinds = all.length ? KINDS.filter((k) => k === 'claim' || all.some((n) => may(k, n))) : EMPTY_CASE;
  return kinds.slice(0, MOST).map((kind) => {
    if (kind === 'footprint') return { kind, value: '' };
    if (fits(kind, chosen)) return { kind, ...named(kind, chosen) };
    const own = all.filter((n) => fits(kind, n) && mine(n));
    return { kind, ...(own.length === 1 && kind !== 'claim' ? named(kind, own[0]) : { value: '' }) };
  });
}

/** The whole question, in the language of the investigator. */
export function questionText({ kind, value, strange }, t) {
  const about = !value ? t(`q.blank.${kind}`) : strange ? t('q.strange', { about: value }) : value;
  return `${t(`q.ask.${kind}`, { about })} ${t('q.end')}`;
}
