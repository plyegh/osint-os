// Names of the checks. The engine sends English and (when there is one) Korean text for each module.
const byName = (modules, name) => (modules || []).find((m) => m.name === name);

// Not a check that one can choose: the AI uses it (core/webpage.py).
const WEB_PAGE = { en: 'Web page read for the AI', ko: 'AI가 읽은 웹페이지' };
// Not a check either: the source of an item that an AI put into the case with its conclusions.
const WRITTEN = { en: 'Written by an AI', ko: 'AI가 적음' };

export function moduleTitle(name, lang, modules) {
  if (name === 'web.page') return WEB_PAGE[lang] || WEB_PAGE.en;
  if (name === 'ai') return WRITTEN[lang] || WRITTEN.en;
  const m = byName(modules, name);
  return (lang === 'ko' && m?.title_ko) || m?.title || String(name || '');
}

export function moduleDescription(m, lang) {
  return (lang === 'ko' && m.description_ko) || m.description || '';
}
