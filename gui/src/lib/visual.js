// Entity/level visuals from the design system: colours come from tokens.css custom
// properties (never hard-coded), icons from the branding SVGs (ux.md §4, README "Using the tokens").
const entitySvgs = import.meta.glob('../../../os/overlay/includes.chroot/usr/share/osint-os/branding/entities/*.svg', {
  query: '?raw', import: 'default', eager: true,
});
const levelSvgs = import.meta.glob('../../../os/overlay/includes.chroot/usr/share/osint-os/branding/levels/*.svg', {
  query: '?raw', import: 'default', eager: true,
});

const byName = (globbed) => Object.fromEntries(
  Object.entries(globbed).map(([p, svg]) => [p.split('/').pop().replace('.svg', ''), svg]));

export const ENTITY_SVG = byName(entitySvgs);
export const LEVEL_SVG = byName(levelSvgs);
export const ENTITY_TYPES = Object.keys(ENTITY_SVG).sort();
export const LEVELS = ['passive', 'direct', 'active'];
export const LEVEL_ORDER = { passive: 0, direct: 1, active: 2 };

const TYPE_LABELS = {
  en: { domain: 'Domain', ip: 'IP', netblock: 'Netblock', asn: 'ASN', url: 'URL', email: 'Email',
    username: 'Username', account: 'Account', person: 'Person', organization: 'Organization', phone: 'Phone',
    certificate: 'Certificate', technology: 'Technology', file: 'File', image: 'Image', geo: 'Location',
    hash: 'Hash', crypto_address: 'Crypto address', keyword: 'Keyword', aircraft: 'Aircraft', vessel: 'Vessel' },
  ko: { domain: '도메인', ip: 'IP', netblock: '넷블록', asn: 'ASN', url: 'URL', email: '이메일',
    username: '사용자명', account: '계정', person: '인물', organization: '조직', phone: '전화번호',
    certificate: '인증서', technology: '기술', file: '파일', image: '이미지', geo: '위치',
    hash: '해시', crypto_address: '암호화폐 주소', keyword: '키워드', aircraft: '항공기', vessel: '선박' },
};
export function typeLabel(type, lang = 'en') {
  return (TYPE_LABELS[lang] || TYPE_LABELS.en)[type] || TYPE_LABELS.en[type] || String(type || '?');
}
export const MONO_TYPES = new Set(['domain', 'ip', 'netblock', 'asn', 'url', 'email', 'username', 'hash',
  'crypto_address', 'certificate', 'phone', 'geo', 'aircraft', 'vessel']);

export function cssVar(name, fallback = '#888888') {
  if (typeof document === 'undefined') return fallback;
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return v || fallback;
}

export function entityColorVar(type) {
  const t = ENTITY_SVG[type] ? type : 'keyword';
  return `--color-entity-${t.replace('_', '-')}`;
}

/** data: URI of an icon SVG with currentColor replaced (data: is allowed by the CSP img-src). */
export function svgDataUri(svg, color) {
  const coloured = String(svg || '').replace(/currentColor/g, color);
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(coloured)}`;
}

export function entityIconUri(type, color) {
  return svgDataUri(ENTITY_SVG[type] || ENTITY_SVG.keyword, color);
}

export function levelIconUri(level, color) {
  return svgDataUri(LEVEL_SVG[level] || LEVEL_SVG.active, color);
}

export function maxLevel(levels) {
  let best = 'passive';
  for (const l of levels) if ((LEVEL_ORDER[l] ?? 2) > LEVEL_ORDER[best]) best = LEVEL_ORDER[l] === undefined ? 'active' : l;
  return best;
}
