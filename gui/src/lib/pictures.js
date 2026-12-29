// Pictures that the AI has seen (`tool_result.result.pictures`, ai-gateway.md). They were made new in the sandbox of the gateway, but
// what arrives here is checked again: two formats and nothing that could leave the data: address.
const START = { 'image/jpeg': '/9j/', 'image/png': 'iVBORw0KGgo' };       // how such a file begins, in base64
const MAX_BASE64 = 1_400_000;
const side = (n) => Number.isInteger(n) && n > 0 && n <= 20_000;

function read(p) {
  const mime = typeof p?.mime === 'string' && Object.hasOwn(START, p.mime) ? p.mime : '';
  if (!mime || !side(p.width) || !side(p.height) || !/^[0-9a-f]{64}$/.test(p.sha256)) return null;
  if (typeof p.data !== 'string' || p.data.length > MAX_BASE64 || !p.data.startsWith(START[mime]) || !/^[A-Za-z0-9+/]+={0,2}$/.test(p.data)) return null;
  return { src: `data:${mime};base64,${p.data}`, width: p.width, height: p.height, sha256: p.sha256 };
}

/** {result, pictures}: the bytes are taken out of the result, which is shown as text. */
export function takePictures(result) {
  if (!Array.isArray(result?.pictures)) return { result, pictures: [] };
  const seen = new Set();
  return {
    result: { ...result, pictures: result.pictures.slice(0, 4).map((p) => ({ mime: p?.mime, width: p?.width, height: p?.height, sha256: p?.sha256 })) },
    pictures: result.pictures.slice(0, 4).map(read).filter((p) => p && !seen.has(p.sha256) && seen.add(p.sha256)),
  };
}

export const KEPT = 20;
/** A long chat must not fill the memory: only the newest pictures stay. */
export function keepNewest(items) {
  let left = KEPT;
  return items.slice().reverse().map((x) => {
    const n = x.tool?.pictures?.length || 0;
    if (!n) return x;
    left -= n;
    return left >= 0 ? x : { tool: { ...x.tool, pictures: [], dropped: true } };
  }).reverse();
}
