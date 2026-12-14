import { createRemoteJWKSet, jwtVerify } from 'jose';
import { Firestore, parseServiceAccount } from './firestore.js';

const COLLECTION = 'portfolioContent', DOC = 'main', MESSAGES = 'contactMessages';
const ALLOWED = ['profile', 'site', 'education', 'experiences', 'skills', 'projects', 'publications', 'awards', 'workshops', 'leadership', 'references', 'services', 'coursework', 'hobbies'];
const ITEM_LISTS = ['education', 'experiences', 'projects', 'publications', 'awards', 'workshops', 'leadership', 'references', 'services'];
const JWKS = createRemoteJWKSet(new URL('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com'));

class HttpError extends Error { constructor(status, message) { super(message); this.status = status; } }

function corsHeaders(request, env) {
  const origins = (env.CLIENT_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
  const origin = request.headers.get('Origin');
  const h = { 'Vary': 'Origin', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' };
  if (origin && origins.includes(origin)) {
    h['Access-Control-Allow-Origin'] = origin;
    h['Access-Control-Allow-Methods'] = 'GET,POST,PUT,PATCH,DELETE,OPTIONS';
    h['Access-Control-Allow-Headers'] = 'Content-Type, Authorization';
    h['Access-Control-Max-Age'] = '86400';
  }
  return h;
}
const json = (data, status, cors) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json', ...cors } });

async function requireAdmin(request, env) {
  const token = (request.headers.get('Authorization') || '').replace(/^Bearer /, '');
  if (!token) throw new HttpError(401, 'Authentication token is required.');
  const projectId = parseServiceAccount(env).project_id;
  let payload;
  try {
    ({ payload } = await jwtVerify(token, JWKS, { issuer: `https://securetoken.google.com/${projectId}`, audience: projectId }));
  } catch { throw new HttpError(401, 'Your session is invalid or expired. Please sign in again.'); }
  if (payload.admin !== true) throw new HttpError(403, 'Administrator access is required.');
  return payload;
}

async function body(request, max = 4_000_000) {
  const text = await request.text();
  if (text.length > max) throw new HttpError(413, 'Request body is too large.');
  try { return text ? JSON.parse(text) : {}; } catch { throw new HttpError(400, 'Invalid JSON body.'); }
}
function cleanContent(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null;
  const out = {};
  for (const k of ALLOWED) if (input[k] !== undefined && input[k] !== null) out[k] = input[k];
  return out;
}
function withoutDrafts(content) {
  if (!content) return content;
  const out = { ...content };
  for (const k of ITEM_LISTS) if (Array.isArray(out[k])) out[k] = out[k].filter((i) => !(i && typeof i === 'object' && !Array.isArray(i) && i.status === 'draft'));
  return out;
}
const clip = (v, n) => String(v || '').trim().slice(0, n);
const hits = new Map(); // best-effort per-isolate throttle for the contact form
function throttled(ip) {
  const now = Date.now(); const list = (hits.get(ip) || []).filter((t) => now - t < 3_600_000);
  list.push(now); hits.set(ip, list); return list.length > 8;
}
async function sha1Hex(text) {
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
const cloudinaryOk = (env) => !!(env.CLOUDINARY_CLOUD_NAME && env.CLOUDINARY_API_KEY && env.CLOUDINARY_API_SECRET);

async function route(request, env) {
  const url = new URL(request.url); const { pathname } = url; const m = request.method;
  const db = () => new Firestore(env);

  if (pathname === '/api/health' && m === 'GET') {
    let firebase = 'not-configured'; try { parseServiceAccount(env); firebase = 'configured'; } catch {}
    return [{ status: 'ok', service: 'rokeya-portfolio-api', runtime: 'cloudflare-worker', firebase, cloudinary: cloudinaryOk(env) ? 'configured' : 'not-configured' }, 200];
  }
  if (pathname === '/api/contact' && m === 'POST') {
    const b = await body(request, 50_000);
    const name = clip(b.name, 100), email = clip(b.email, 180), subject = clip(b.subject, 180), message = clip(b.message, 5000);
    if (!name || !/^\S+@\S+\.\S+$/.test(email) || !message) throw new HttpError(400, 'Please provide a valid name, email and message.');
    if (throttled(request.headers.get('CF-Connecting-IP') || 'unknown')) throw new HttpError(429, 'Too many messages. Please try again later.');
    await db().add(MESSAGES, { name, email, subject, message, status: 'unread', createdAt: new Date().toISOString() });
    return [{ message: 'Thanks! Your message has been received.' }, 201];
  }
  if (pathname === '/api/portfolio' && m === 'GET') {
    const d = (await db().get(`${COLLECTION}/${DOC}`)) || {};
    return [{ content: withoutDrafts(d.content || null), updatedAt: d.updatedAt || null }, 200];
  }

  // ---- everything below needs an administrator ----
  const admin = await requireAdmin(request, env);
  const who = admin.email || admin.user_id || admin.sub;
  const path = `${COLLECTION}/${DOC}`;

  if (pathname === '/api/portfolio/admin' && m === 'GET') {
    const d = (await db().get(path)) || {};
    return [{ content: d.content || null, draft: d.draft || null, updatedAt: d.updatedAt || null, draftUpdatedAt: d.draftUpdatedAt || null }, 200];
  }
  if (pathname === '/api/portfolio/draft' && m === 'PUT') {
    const draft = cleanContent((await body(request)).draft);
    if (!draft) throw new HttpError(400, 'A valid draft object is required.');
    await db().patch(path, { draft, draftUpdatedBy: who, draftUpdatedAt: new Date() }, ['draft', 'draftUpdatedBy', 'draftUpdatedAt']);
    return [{ message: 'Draft saved privately.' }, 200];
  }
  if (pathname === '/api/portfolio/draft' && m === 'DELETE') {
    await db().patch(path, {}, ['draft', 'draftUpdatedBy', 'draftUpdatedAt']);
    return [{ message: 'Draft discarded.' }, 200];
  }
  if (pathname === '/api/portfolio' && m === 'PUT') {
    const content = cleanContent((await body(request)).content);
    if (!content) throw new HttpError(400, 'A valid content object is required.');
    const now = new Date();
    await db().patch(path, { content, updatedBy: who, updatedAt: now }, ['content', 'updatedBy', 'updatedAt', 'draft', 'draftUpdatedBy', 'draftUpdatedAt']);
    return [{ message: 'Portfolio published successfully.', content, updatedAt: now.toISOString() }, 200];
  }
  if (pathname === '/api/messages' && m === 'GET') return [{ messages: await db().list(MESSAGES, 'createdAt') }, 200];
  const msg = pathname.match(/^\/api\/messages\/([A-Za-z0-9_-]+)$/);
  if (msg && m === 'PATCH') {
    const status = (await body(request, 5000)).status;
    if (!['unread', 'read', 'archived'].includes(status)) throw new HttpError(400, 'Invalid message status.');
    await db().patch(`${MESSAGES}/${msg[1]}`, { status }, ['status']);
    return [{ message: 'Message updated.' }, 200];
  }
  if (msg && m === 'DELETE') { await db().remove(`${MESSAGES}/${msg[1]}`); return [{ message: 'Message deleted.' }, 200]; }
  if (pathname === '/api/media/signature' && m === 'POST') {
    if (!cloudinaryOk(env)) throw new HttpError(503, 'Cloudinary is not configured on the API.');
    const timestamp = Math.round(Date.now() / 1000), folder = 'portfolio';
    const signature = await sha1Hex(`folder=${folder}&timestamp=${timestamp}${env.CLOUDINARY_API_SECRET}`);
    return [{ cloudName: env.CLOUDINARY_CLOUD_NAME, apiKey: env.CLOUDINARY_API_KEY, timestamp, folder, signature }, 200];
  }
  throw new HttpError(404, 'Not found.');
}

export default {
  async fetch(request, env) {
    const cors = corsHeaders(request, env);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    try {
      const [data, status] = await route(request, env);
      return json(data, status, cors);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status, cors);
      console.error(e);
      const configIssue = /service account|secret is missing/i.test(e.message || '');
      return json({ error: configIssue ? 'Firebase is not configured on the API.' : 'Internal server error.' }, configIssue ? 503 : 500, cors);
    }
  },
};
