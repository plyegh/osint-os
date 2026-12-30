// Sentences for key findings (contract C5): the engine sends `kind` + `params`, the words live in
// i18n. `params` are UNTRUSTED text: only ever put into plain strings here.
import { fileDate, listDate } from './attrs.js';
import { codeKind, signerReason } from './media.js';
import { moduleTitle } from './modules.js';
import { errorCode } from './run.js';
import { middle, visible } from './safe.js';
import { typeLabel } from './visual.js';

const GROUP = { location: 'place', date: 'date', document_field: 'text', ocr_text: 'text', contacts: 'contact', signature_altered: 'file', signature_valid: 'file', signature_unknown: 'file', video_frames: 'file', looks_alike: 'file', code_secret: 'text',
  sanctions_candidate: 'match', list_outdated: 'match', list_missing: 'match', list_left_out: 'match', disposable_email: 'contact', email_suspicious: 'file', dangerous_attachment: 'file', ai_generated: 'file', type_mismatch: 'file', edited_with: 'file', hidden_text: 'text', module_failed: '',
  same_business_number: 'site', shared_certificate: 'site', young_domain: 'site', shared_ip: 'site', same_favicon: 'site', same_picture: 'site' };
const ICON = { location: 'geo', date: 'keyword', taken: 'image', document_field: 'file', ocr_text: 'image', contacts: 'email', edited_with: 'file', code: 'image', looks_alike: 'image', signature_valid: 'file', signature_unknown: 'file', video_frames: 'file',
  same_business_number: 'organization', shared_certificate: 'certificate', young_domain: 'domain', shared_ip: 'ip', same_favicon: 'domain', same_picture: 'image' };
export const LISTS_COMMAND = 'osint data update sanctions';
const FIELD = { place: 'place', date: 'date', contact: 'contact' };
export const findingGroup = (f) => (f.kind === 'document_field' && FIELD[f.params?.group]) || (GROUP[f.kind] ?? 'text');
// what the sender of an imported case says about a signature or a code is not repeated as a result of ours
const notShown = (f) => f.params?.checked_here === false && /^(signature_|code)/.test(f.kind);
// about the lists, not about the subject: there is nothing to confirm
export const noVerdict = (f) => ['module_failed', 'list_missing', 'list_left_out', 'list_outdated'].includes(f.kind) || notShown(f);
export const isOpenCheck = (f) => f.severity === 'check' && f.status === 'open';

// codes of core/findings.py; anything else is left out
const SIGNS = ['from_missing', 'from_many', 'from_malformed', 'from_decoy', 'reply_to', 'return_path', 'auth_failed',
  'repeated_header', 'long_header', 'link_text'];
const FLAGS = ['hidden_name', 'double_extension', 'program'];
const rows = (v) => (Array.isArray(v) ? v.filter((x) => x && typeof x === 'object') : []);

const str = (v, max = 300) => {
  if (v === null || v === undefined) return '';
  const s = visible(Array.isArray(v) ? v.filter((x) => typeof x !== 'object').join(', ') : typeof v === 'object' ? '' : v);
  return s.length > max ? `${s.slice(0, max)}…` : s;
};

export function entityName(id, nodes) {
  const node = nodes?.get?.(id);
  return node ? String(node.value) : String(id || '').split(':').slice(1).join(':');
}

/** {title, sub[], value, icon, command}: `command` is one to run in a terminal; `value` is what "Look further" starts from ('' = nothing). */
export function describeFinding(f, { t, lang, nodes, modules }) {
  const p = f.params && typeof f.params === 'object' ? f.params : {};
  const item = middle(entityName(f.entity_id, nodes), 60);
  const sub = item ? [item] : [];
  const out = (title, extra = [], value = '') => ({ title, sub: [...sub, ...extra.filter(Boolean)], value, icon: ICON[f.kind] || 'keyword' });
  if (notShown(f)) return { ...out(t(f.kind.startsWith('code') ? 'finding.code.theirs' : 'sig.title'), [t('media.fromSender')]), theirs: true };
  switch (f.kind) {
    case 'signature_altered':
      return out(t('finding.signature_altered'), [t('finding.signature_altered.sub'), str(p.signer) ? t('sig.altered.name', { name: str(p.signer) }) : '']);
    case 'signature_valid':
      return out(t('finding.signature_valid', { name: str(p.signer) || '?' }), [t('finding.signature_valid.sub')]);
    case 'signature_unknown':
      return out(t('finding.signature_unknown', { name: str(p.signer) || '?' }), [signerReason(p.reason, t)]);
    case 'code':
      return out(t('finding.code', { kind: t(`codes.kind.${codeKind(p.content)}`), text: str(p.text, 240) }), [str(p.format, 40)]);
    case 'code_secret':
      return out(t('codes.secret', { kind: t(`codes.kind.${codeKind(p.content, true)}`) }), [str(p.format, 40)]);
    case 'video_frames':
      return out(t('frames.title', { n: str(p.count, 10) || '?' }), [t('finding.video_frames.sub')]);
    case 'looks_alike':
      return out(t('finding.looks_alike', { name: middle(str(p.other), 60) || '?' }), [Number.isInteger(p.distance) ? t('alike.distance', { n: p.distance }).replace(/^\(|\)$/g, '') : '',
        Number.isInteger(p.more) && p.more > 0 ? t('finding.looks_alike.more', { n: p.more }) : '', t('finding.looks_alike.sub')]);
    case 'sanctions_candidate':        // a candidate, never an identification (contract D2)
      return out(t('finding.sanctions_candidate', { name: str(p.matched_name) || '?' }), [
        t('finding.sanctions_candidate.sub', { list: str(p.list, 40) || '?', date: str(listDate(p, t), 60) || '?', ref: str(p.ref, 60) || '?', score: str(p.score, 10) || '?' }),
        p.by === 'id' ? '' : t('finding.sanctions_candidate.note')]);
    case 'list_outdated':
      return { ...out(t(p.days < 0 ? 'finding.list_outdated.future' : 'finding.list_outdated', { list: str(p.list, 40) || '?', days: str(p.days, 10) || '?' }),
        [t('finding.list_outdated.sub', { date: str(p.list_date, 40) || '?' })]), command: LISTS_COMMAND };
    case 'list_missing': {
      const why = ['damaged', 'unsupported'].includes(p.reason) ? p.reason : 'missing';
      return { ...out(t('finding.list_missing', { lists: str(p.lists) || '?' }), [t(`finding.list_missing.${why}`)]),
        command: why === 'unsupported' ? '' : LISTS_COMMAND };
    }
    case 'list_left_out':
      return out(t('finding.list_left_out', { n: str(p.count, 10) || '?' }), [t('finding.list_left_out.sub')]);
    case 'email_suspicious':
      return out(t('finding.email_suspicious'), rows(p.signs).filter((x) => SIGNS.includes(x.code))
        .map((x) => t(`finding.sign.${x.code}`, { shown: str(x.shown, 160), real: str(x.real, 160) })));
    case 'dangerous_attachment':
      return out(t('finding.dangerous_attachment', { name: str(p.name, 120) || '?' }),
        [(Array.isArray(p.flags) ? p.flags : []).filter((x) => FLAGS.includes(x)).map((x) => t(`finding.flag.${x}`)).join(', ')]);
    case 'ai_generated':
      return out(t('finding.ai_generated'), [t(str(p.tool) ? 'finding.ai_generated.sub' : 'finding.ai_generated.subUnknown', { tool: str(p.tool), basis: str(p.basis) || '?' }) + (p.signature === 'checked' ? '' : t('finding.ai_generated.unchecked'))]);
    case 'type_mismatch':
      return out(t('finding.type_mismatch'), [str(p.detail)]);
    case 'module_failed': {
      const code = errorCode(p.code);
      return out(t('finding.module_failed', { check: moduleTitle(p.module || f.module, lang, modules), reason: t(`err.code.${code}`) }),
        [code === 'error' || code === 'bad_input' ? str(p.message) : '']);
    }
    case 'hidden_text':
      return out(t('finding.hidden_text'), [str(p.text, 160) || str(p.characters)]);
    case 'disposable_email':
      return out(t('finding.disposable_email', { value: str(p.email) || item }));
    case 'same_business_number': {
      const more = Number(p.count) - (Array.isArray(p.domains) ? p.domains.length : 0);
      return out(t('finding.same_business_number', { value: str(p.number, 20) || item }), [str(p.domains) + (more > 0 ? ', …' : ''), t('finding.same_business_number.sub')]);
    }
    case 'shared_certificate':
      return out(t('finding.shared_certificate', { list: str(p.domains) || '?' }), [str(p.since, 20) ? t('finding.shared_certificate.since', { date: str(p.since, 20) }) : '', t('finding.shared_certificate.sub')]);
    case 'young_domain':
      return out(t('finding.young_domain', { value: str(p.domain, 100) || item, n: str(p.days, 10) || '?' }), [t('finding.young_domain.sub', { date: str(p.registered, 20) || '?' })]);
    case 'shared_ip':
      return out(t('finding.shared_ip', { list: str(p.domains) || '?' }), [str(p.ips) === item ? '' : str(p.ips), t('finding.shared_ip.sub')]);
    case 'same_favicon':
      return { ...out(t('finding.same_favicon', { list: str(p.domains) || '?' })), sub: [t('finding.same_favicon.sub')] };
    case 'same_picture': {
      const near = Number.isInteger(p.distance);
      return out(t(near ? 'finding.same_picture.near' : 'finding.same_picture', { list: str(p.domains) || '?' }), [near ? t('alike.distance', { n: p.distance }).replace(/^\(|\)$/g, '') : '', t('finding.same_picture.sub')]);
    }
    case 'location':
      return { ...out(t('finding.location', { value: [str(p.lat), str(p.lon)].filter(Boolean).join(', ') })), sub: [str(p.file, 60)].filter(Boolean) };
    case 'taken':
      return { ...out(t('finding.taken', { value: str(p.value) || str(p.time) })), sub: [str(p.file, 60)].filter(Boolean) };
    case 'document_field':
      return out(t('finding.document_field', { label: str(p.label, 80), value: str(p.value) }), [], str(p.value, 200));
    case 'ocr_text':
      return out(t('finding.ocr_text', { value: str(p.text, 240) }),
        [p.confidence ? t('finding.ocr_text.sub', { n: str(p.confidence) }) : '']);
    case 'date': {
      const both = Array.isArray(p.readings) && p.readings.length > 1 ? p.readings : null;       // 07/12/2024
      return out(t('finding.date', { value: str(p.date) }), [both ? t('finding.date.ambiguous', { a: str(both[0]), b: str(both[1]) }) : '']);
    }
    case 'contacts': {
      const values = Array.isArray(p.values) ? p.values : [];
      const others = Array.isArray(p.someone_else) ? p.someone_else : [];        // an AI said so
      return { ...out(t('finding.contacts', { list: `${typeLabel(str(p.type), lang)} ${Number(p.count) || values.length}` })),
        sub: [str(values.map((v) => middle(String(v), 60))) + (p.count > values.length ? ', …' : ''),
          others.length ? t('finding.contacts.else', { list: str(others.map((v) => middle(String(v), 60))) }) : ''].filter(Boolean), icon: str(p.type) };
    }
    case 'edited_with': {
      const date = fileDate(p.date) || str(p.date);
      return out(t(date ? 'finding.edited_with.date' : 'finding.edited_with', { tool: str(p.tool), date }));
    }
    default:
      return out(t('finding.other', { kind: str(f.kind).replace(/_/g, ' '), value: str(p.value) || str(p.text) }));
  }
}
