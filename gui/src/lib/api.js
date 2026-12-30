// Thin client for the Studio backend. Same-origin only; authentication is the HttpOnly
// session cookie (never visible here). Every state-changing request carries the custom
// X-OSINT-Studio header the backend requires for cookie-authenticated mutations.

const listeners = new Set();
export function onAuthLost(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export class ApiError extends Error {
  constructor(status, detail, code = '') {
    super(typeof detail === 'string' ? detail : `HTTP ${status}`);
    this.code = code;          // stable word of the engine, e.g. bad_value
    this.status = status;
    this.detail = detail;
  }
}

const enc = encodeURIComponent;
export const path = {
  case: (c) => `/api/cases/${enc(c)}`,
  entity: (c, id) => `/api/cases/${enc(c)}/entities/${id.split('/').map(enc).join('/')}`,
  note: (c, id) => `/api/cases/${enc(c)}/notes/${id.split('/').map(enc).join('/')}`,
  aiSummary: (c) => `/api/cases/${enc(c)}/ai-summary`,
  aiSummaryEarlier: (c) => `/api/cases/${enc(c)}/ai-summary?earlier=true`,
  aiNotes: (c) => `/api/cases/${enc(c)}/ai-notes`,
  thumbnail: (c, id) => `/api/cases/${enc(c)}/thumbnails/${id.split('/').map(enc).join('/')}`,
  findings: (c) => `/api/cases/${enc(c)}/findings`,
  finding: (c, id) => `/api/cases/${enc(c)}/findings/${enc(id)}`,
  runs: (c) => `/api/cases/${enc(c)}/runs`,
  watches: (c) => `/api/cases/${enc(c)}/watches`,
  watch: (c, id) => `/api/cases/${enc(c)}/watches/${enc(id)}`,
  watchSources: (c, id) => `/api/cases/${enc(c)}/watches/sources?entity_id=${enc(id)}`,
  gone: (c) => `/api/cases/${enc(c)}/gone`,
  changes: (c) => `/api/cases/${enc(c)}/changes`,
  changesSeen: (c) => `/api/cases/${enc(c)}/changes/seen`,
  exports: (c) => `/api/cases/${enc(c)}/exports`,
  guides: (c) => `/api/cases/${enc(c)}/guides`,
  guideStep: (c, guide, step) => `/api/cases/${enc(c)}/guides/${enc(guide)}/${enc(step)}`,
  reportDraft: (c) => `/api/cases/${enc(c)}/report/draft`,
  entities: (c) => `/api/cases/${enc(c)}/entities`,
  countEntities: (c) => `/api/cases/${enc(c)}/entities/count`,
  doc: (name, lang) => `/api/docs/${enc(name)}/view?lang=${lang === 'ko' ? 'ko' : 'en'}`,
  evidence: (c, sha) => `/api/cases/${enc(c)}/evidence/${enc(sha)}`,
  runEvents: (c, run) => `/api/cases/${enc(c)}/runs/${enc(run)}/events`,
};

async function readReply(r) {
  if (r.status === 401) listeners.forEach((fn) => fn());
  if (r.status === 204) return null;
  let data = null;
  const ct = r.headers.get('content-type') || '';
  if (ct.includes('application/json')) data = await r.json();
  if (!r.ok) {
    let detail = data && data.detail;
    const code = data?.code || detail?.code || '';
    if (Array.isArray(detail)) detail = detail.map((d) => d.msg).join('; ');
    else if (detail?.message) detail = detail.message;
    throw new ApiError(r.status, detail || `HTTP ${r.status}`, code);
  }
  return data;
}

/** The raw file is the request body; the browser reads it from the disk piece by piece. */
async function sendFile(url, file) {
  return readReply(await fetch(url, {
    method: 'POST',
    headers: { Accept: 'application/json', 'X-OSINT-Studio': '1', 'Content-Type': 'application/octet-stream' },
    body: file,
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
  }));
}

/** Copy one File of the investigator into the case. */
export const uploadFile = (caseName, file) => sendFile(`${path.case(caseName)}/files?name=${enc(file.name)}`, file);

export const MAX_UPLOAD = 512 * 1024 * 1024;       // MAX_UPLOAD of studio/server.py
/** A case archive -> {name, imported, before} of the new case. The size is checked here too: a refused upload is cut off without an answer. */
export async function importCase(file) {
  if (file.size > MAX_UPLOAD) throw new ApiError(413, 'too large');
  return sendFile('/api/cases/import', file);
}

export async function request(method, url, body, { signal } = {}) {
  const headers = { Accept: 'application/json' };
  if (method !== 'GET') headers['X-OSINT-Studio'] = '1';
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(url, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    signal,
  });
  return readReply(r);
}

export const api = {
  get: (url, opts) => request('GET', url, undefined, opts),
  post: (url, body = {}) => request('POST', url, body),
  put: (url, body = {}) => request('PUT', url, body),
  patch: (url, body = {}) => request('PATCH', url, body),
  del: (url, body) => request('DELETE', url, body),
};

// Server-Sent Events over fetch (so POST bodies work for the AI chat). Calls onEvent(name, data).
export async function streamSSE(url, { method = 'GET', body, signal, onEvent }) {
  const headers = { Accept: 'text/event-stream' };
  if (method !== 'GET') headers['X-OSINT-Studio'] = '1';
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch(url, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
    cache: 'no-store',
    signal,
  });
  if (r.status === 401) listeners.forEach((fn) => fn());
  if (!r.ok) {
    let detail = `HTTP ${r.status}`;
    try {
      detail = (await r.json()).detail || detail;
    } catch {
      /* not json */
    }
    throw new ApiError(r.status, detail);
  }
  const reader = r.body.getReader();
  const dec = new TextDecoder();
  let buf = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let idx;
    while ((idx = buf.indexOf('\n\n')) >= 0) {
      const chunk = buf.slice(0, idx);
      buf = buf.slice(idx + 2);
      const parsed = parseSSEChunk(chunk);
      if (parsed) onEvent(parsed.event, parsed.data);
    }
    if (buf.length > 4_000_000) throw new Error('event too large');
  }
}

export function parseSSEChunk(chunk) {
  let event = 'message';
  const data = [];
  for (const line of chunk.split('\n')) {
    if (line.startsWith(':')) continue;
    if (line.startsWith('event: ')) event = line.slice(7);
    else if (line.startsWith('data: ')) data.push(line.slice(6));
  }
  if (!data.length) return null;
  try {
    return { event, data: JSON.parse(data.join('\n')) };
  } catch {
    return null;
  }
}
