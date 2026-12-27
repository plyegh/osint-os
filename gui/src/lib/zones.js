// The time zone times are shown in (contract 1.0.0, U5).

// Browsers still list these old names; Debian and its Python have them only as an extra package.
const RENAMED = { 'Africa/Asmera': 'Africa/Asmara', 'America/Buenos_Aires': 'America/Argentina/Buenos_Aires', 'America/Catamarca': 'America/Argentina/Catamarca',
  'America/Cordoba': 'America/Argentina/Cordoba', 'America/Godthab': 'America/Nuuk', 'America/Indianapolis': 'America/Indiana/Indianapolis',
  'America/Jujuy': 'America/Argentina/Jujuy', 'America/Louisville': 'America/Kentucky/Louisville', 'America/Mendoza': 'America/Argentina/Mendoza',
  'Asia/Calcutta': 'Asia/Kolkata', 'Asia/Katmandu': 'Asia/Kathmandu', 'Asia/Rangoon': 'Asia/Yangon', 'Asia/Saigon': 'Asia/Ho_Chi_Minh',
  'Atlantic/Faeroe': 'Atlantic/Faroe', 'Europe/Kiev': 'Europe/Kyiv', 'Pacific/Enderbury': 'Pacific/Kanton', 'Pacific/Ponape': 'Pacific/Pohnpei', 'Pacific/Truk': 'Pacific/Chuuk' };

/** What is used while nothing was chosen. */
export const usualZone = (lang) => (lang === 'ko' ? 'Asia/Seoul' : 'UTC');
export const zoneOf = (prefs) => prefs.tz || usualZone(prefs.lang);

/** All names to choose from; `chosen` is always among them. */
export function zones(chosen) {
  let all = [];
  try { all = Intl.supportedValuesOf('timeZone'); } catch { /* an old engine: at least the two usual ones */ }
  const names = new Set(['Asia/Seoul', ...(chosen ? [chosen] : []), ...all.map((z) => RENAMED[z] || z)]);
  names.delete('UTC');
  return ['UTC', ...[...names].sort()];
}
