// Names of the checks. The engine sends English and (when there is one) Korean text for each module.
const byName = (modules, name) => (modules || []).find((m) => m.name === name);

export function moduleTitle(name, lang, modules) {
  const m = byName(modules, name);
  return (lang === 'ko' && m?.title_ko) || m?.title || String(name || '');
}

export function moduleDescription(m, lang) {
  return (lang === 'ko' && m.description_ko) || m.description || '';
}
