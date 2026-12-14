// Minimal Firestore REST client for Cloudflare Workers (no firebase-admin, no Node APIs).

const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const enc = (s) => new TextEncoder().encode(s);

export function parseServiceAccount(env) {
  let raw = (env.FIREBASE_SERVICE_ACCOUNT_JSON || '').trim().replace(/^'|'$/g, '');
  if (!raw) throw new Error('FIREBASE_SERVICE_ACCOUNT_JSON secret is missing.');
  const sa = JSON.parse(raw);
  sa.private_key = String(sa.private_key || '').replace(/\\n/g, '\n');
  return sa;
}

let cached = null;
export async function accessToken(sa) {
  if (cached && cached.exp > Date.now() + 60_000) return cached.token;
  const now = Math.floor(Date.now() / 1000);
  const input = `${b64u(enc(JSON.stringify({ alg: 'RS256', typ: 'JWT' })))}.${b64u(enc(JSON.stringify({
    iss: sa.client_email, scope: 'https://www.googleapis.com/auth/datastore',
    aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600,
  })))}`;
  const pem = sa.private_key.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc(input));
  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: `${input}.${b64u(sig)}` }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(`Google token exchange failed: ${data.error_description || data.error || res.status}`);
  cached = { token: data.access_token, exp: Date.now() + (data.expires_in || 3600) * 1000 };
  return cached.token;
}

/* ---- value encoding ---- */
export function toValue(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (v instanceof Date) return { timestampValue: v.toISOString() };
  if (typeof v === 'boolean') return { booleanValue: v };
  if (typeof v === 'number') return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  if (typeof v === 'string') return { stringValue: v };
  if (Array.isArray(v)) return { arrayValue: v.length ? { values: v.map(toValue) } : {} };
  return { mapValue: { fields: toFields(v) } };
}
export function toFields(obj) {
  const fields = {};
  for (const [k, v] of Object.entries(obj)) if (v !== undefined) fields[k] = toValue(v);
  return fields;
}
export function fromValue(v) {
  if ('stringValue' in v) return v.stringValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return v.doubleValue;
  if ('booleanValue' in v) return v.booleanValue;
  if ('timestampValue' in v) return v.timestampValue;
  if ('nullValue' in v) return null;
  if ('arrayValue' in v) return (v.arrayValue.values || []).map(fromValue);
  if ('mapValue' in v) return fromFields(v.mapValue.fields || {});
  return null;
}
export const fromFields = (f = {}) => Object.fromEntries(Object.entries(f).map(([k, v]) => [k, fromValue(v)]));
const docId = (name) => name.split('/').pop();

export class Firestore {
  constructor(env) { this.sa = parseServiceAccount(env); this.base = `https://firestore.googleapis.com/v1/projects/${this.sa.project_id}/databases/(default)/documents`; }
  async call(path, init = {}) {
    const res = await fetch(`${this.base}${path}`, { ...init, headers: { Authorization: `Bearer ${await accessToken(this.sa)}`, 'Content-Type': 'application/json' } });
    if (res.status === 404) return null;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`Firestore ${res.status}: ${data.error?.message || 'request failed'}`);
    return data;
  }
  async get(path) { const d = await this.call(`/${path}`); return d ? { id: docId(d.name), ...fromFields(d.fields) } : null; }
  // Fields listed in `mask` but absent from `data` are deleted.
  async patch(path, data, mask) {
    const q = mask.map((m) => `updateMask.fieldPaths=${encodeURIComponent(m)}`).join('&');
    return this.call(`/${path}?${q}`, { method: 'PATCH', body: JSON.stringify({ fields: toFields(data) }) });
  }
  async add(collection, data) { return this.call(`/${collection}`, { method: 'POST', body: JSON.stringify({ fields: toFields(data) }) }); }
  async remove(path) { return this.call(`/${path}`, { method: 'DELETE' }); }
  async list(collection, orderField, limit = 200) {
    const rows = await this.call(':runQuery', { method: 'POST', body: JSON.stringify({ structuredQuery: {
      from: [{ collectionId: collection }], orderBy: [{ field: { fieldPath: orderField }, direction: 'DESCENDING' }], limit } }) });
    return (rows || []).filter((r) => r.document).map((r) => ({ id: docId(r.document.name), ...fromFields(r.document.fields) }));
  }
}
