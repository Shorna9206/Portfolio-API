// Offline smoke test: mocks Google (OAuth, JWKS, Firestore) and exercises the Worker end to end.
import { generateKeyPairSync } from 'node:crypto';
import { SignJWT, exportJWK, importPKCS8, generateKeyPair } from 'jose';
import assert from 'node:assert/strict';
import worker from '../src/index.js';
import { toFields, fromFields } from '../src/firestore.js';

const { privateKey: saPem } = generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
const sa = { project_id: 'demo-proj', client_email: 'svc@demo-proj.iam.gserviceaccount.com', private_key: saPem };
const env = { FIREBASE_SERVICE_ACCOUNT_JSON: JSON.stringify(sa), CLIENT_ORIGINS: 'https://admin.example.com', CLOUDINARY_CLOUD_NAME: 'c', CLOUDINARY_API_KEY: 'k', CLOUDINARY_API_SECRET: 's' };

const kp = await generateKeyPair('RS256'); const jwk = { ...(await exportJWK(kp.publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' };
const idToken = (claims) => new SignJWT(claims).setProtectedHeader({ alg: 'RS256', kid: 'k1' }).setIssuer('https://securetoken.google.com/demo-proj').setAudience('demo-proj').setSubject('u1').setIssuedAt().setExpirationTime('1h').sign(kp.privateKey);

const store = { content: { projects: [{ title: 'ok' }, { title: 'secret', status: 'draft' }], skills: [{ name: 'a', items: [] }] } };
const calls = [];
globalThis.fetch = async (url, init = {}) => {
  url = String(url); calls.push({ url, method: init.method || 'GET', body: init.body });
  const ok = (o, s = 200) => new Response(JSON.stringify(o), { status: s });
  if (url.includes('securetoken@system')) return ok({ keys: [jwk] });
  if (url.includes('oauth2.googleapis.com')) return ok({ access_token: 'tok', expires_in: 3600 });
  if (url.includes(':runQuery')) return ok([{ document: { name: 'x/contactMessages/m1', fields: toFields({ name: 'A', status: 'unread' }) } }, { readTime: 'x' }]);
  if (url.includes('/portfolioContent/main') && (init.method || 'GET') === 'GET') return ok({ name: 'x/portfolioContent/main', fields: toFields(store) });
  return ok({ name: 'x/doc', fields: {} });
};
const req = (path, { method = 'GET', token, body, origin } = {}) => worker.fetch(new Request('https://api.test' + path, { method, headers: { ...(token ? { Authorization: 'Bearer ' + token } : {}), ...(origin ? { Origin: origin } : {}), 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined }), env);

// encode/decode round trip
const sample = { a: 1, b: 1.5, c: 'x', d: true, e: [], f: ['a', { g: null }], h: {} };
assert.deepEqual(fromFields(toFields(sample)), sample);

let r = await req('/api/health'); assert.equal((await r.json()).firebase, 'configured');
r = await req('/api/portfolio'); let j = await r.json();
assert.equal(j.content.projects.length, 1, 'draft item must be stripped from public API');
r = await req('/api/portfolio/admin'); assert.equal(r.status, 401);
const user = await idToken({ admin: false }); r = await req('/api/portfolio/admin', { token: user }); assert.equal(r.status, 403);
const admin = await idToken({ admin: true, email: 'me@x.com' });
r = await req('/api/portfolio/admin', { token: admin }); j = await r.json(); assert.equal(j.content.projects.length, 2, 'admin sees drafts');
r = await req('/api/portfolio', { method: 'PUT', token: admin, body: { content: { projects: [], bogus: 1 } } }); assert.equal(r.status, 200);
const pub = calls.findLast((c) => c.method === 'PATCH');
assert.ok(pub.url.includes('updateMask.fieldPaths=draft'), 'publish clears draft'); assert.ok(!('bogus' in fromFields(JSON.parse(pub.body).fields).content), 'unknown keys dropped');
r = await req('/api/portfolio/draft', { method: 'PUT', token: admin, body: { draft: { projects: [] } } }); assert.equal(r.status, 200);
r = await req('/api/portfolio/draft', { method: 'PUT', token: admin, body: {} }); assert.equal(r.status, 400);
r = await req('/api/messages', { token: admin }); assert.equal((await r.json()).messages[0].id, 'm1');
r = await req('/api/messages/m1', { method: 'PATCH', token: admin, body: { status: 'read' } }); assert.equal(r.status, 200);
r = await req('/api/messages/m1', { method: 'PATCH', token: admin, body: { status: 'nope' } }); assert.equal(r.status, 400);
r = await req('/api/media/signature', { method: 'POST', token: admin }); j = await r.json(); assert.match(j.signature, /^[0-9a-f]{40}$/);
r = await req('/api/contact', { method: 'POST', body: { name: 'N', email: 'bad', message: 'm' } }); assert.equal(r.status, 400);
r = await req('/api/contact', { method: 'POST', body: { name: 'N', email: 'n@x.com', message: 'hi' } }); assert.equal(r.status, 201);
r = await req('/api/portfolio', { origin: 'https://admin.example.com' }); assert.equal(r.headers.get('Access-Control-Allow-Origin'), 'https://admin.example.com');
r = await req('/api/portfolio', { origin: 'https://evil.example' }); assert.equal(r.headers.get('Access-Control-Allow-Origin'), null);
r = await req('/api/portfolio', { method: 'OPTIONS', origin: 'https://admin.example.com' }); assert.equal(r.status, 204);
console.log('worker smoke test: all checks passed');
