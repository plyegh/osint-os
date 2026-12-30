// Notes that an AI wrote (gateway tool `record`): "[certainty] text", then the addresses where it can be read, one per line.
// All of it is UNTRUSTED text: it is only split here, the page shows the parts as text and as buttons that ask before they open.
import { externalUrl, visible } from './safe.js';

/** The groups of the overview, in their order. '' = the AI gave no certainty. */
export const CERTAINTY = ['sure', 'likely', 'weak', '', 'someone_else'];
const VERDICT = /^\[(sure|likely|weak|someone_else)\] /;       // core/findings.py
const NAMES = { claude: 'Claude Code', codex: 'Codex', anthropic: 'Claude', openai: 'OpenAI', xai: 'Grok', ollama: 'Ollama' };
const UNNAMED = ['local', 'osint-ai'];          // the gateway knows who called, but not which program it was

const IMPORTED = /^imported:/;
export const cameWithFile = (actor) => IMPORTED.test(String(actor ?? ''));
export const byAi = (actor) => /^(ai|mcp):/.test(String(actor ?? '').replace(IMPORTED, ''));

/** The program behind mcp:claude or ai:xai, '' when it is not known. */
export function aiProgram(actor) {
  const id = String(actor ?? '').replace(IMPORTED, '').replace(/^(ai|mcp):/, '');
  if (UNNAMED.includes(id)) return '';
  return Object.hasOwn(NAMES, id) ? NAMES[id] : visible(id.slice(0, 40));
}

const UNSEEN = ' [source_not_seen]';             // core/ai_notes.py: after a source that nobody had opened or seen in the case

/** {said, parts: [{text} | {url}]}, `unseen: true` on a marked source: a line that is nothing but a web address is a link, everything else stays text. */
export function readAiNote(text) {
  const all = String(text ?? '');
  const said = VERDICT.exec(all)?.[1] || '';
  const parts = [];
  for (const [i, whole] of all.slice(said ? said.length + 3 : 0).split('\n').entries()) {
    const last = parts.at(-1);
    const marked = i > 0 && whole.endsWith(UNSEEN);
    const line = marked ? whole.slice(0, -UNSEEN.length) : whole;
    const mark = marked ? { unseen: true } : {};
    if (/^https?:\/\/\S+$/i.test(line) && externalUrl(line).ok) parts.push({ url: line, ...mark });
    else if (marked) parts.push({ text: line, ...mark });
    else if (last && 'text' in last && !last.unseen) last.text += `\n${line}`;
    else if (line.trim()) parts.push({ text: line });
  }
  return { said, parts };
}
