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

/** The id of a picture, the value of anything else; '' when it is not fit for one line of text. */
function named(kind, node) {
  const v = String((kind === 'picture' ? node.id : node.value) ?? '').trim();
  return v.length > LONGEST || /[\r\n]/.test(v) || hasInvisible(v) ? '' : v;
}

/** [{kind, value}]; `value` is '' when the investigator has to say what it is about. */
export function questionsFor(nodes, chosenId) {
  const chosen = nodes.get(chosenId);
  const all = [...nodes.values()];
  // "I am the person behind it": only about what the investigator entered, and they write the name themselves
  const may = (kind, node) => fits(kind, node) && (kind !== 'footprint' || mine(node));
  let kinds = KINDS.filter((k) => may(k, chosen));
  if (!kinds.length) kinds = all.length ? KINDS.filter((k) => k === 'claim' || all.some((n) => may(k, n))) : EMPTY_CASE;
  return kinds.slice(0, MOST).map((kind) => {
    if (kind === 'footprint') return { kind, value: '' };
    if (fits(kind, chosen)) return { kind, value: named(kind, chosen) };
    const own = all.filter((n) => fits(kind, n) && mine(n));
    return { kind, value: own.length === 1 && kind !== 'claim' ? named(kind, own[0]) : '' };
  });
}

/** The whole question, in the language of the investigator. */
export const questionText = ({ kind, value }, t) => `${t(`q.ask.${kind}`, { about: value || t(`q.blank.${kind}`) })} ${t('q.end')}`;
