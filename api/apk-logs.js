import { getCache } from '@vercel/functions';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
// APK Lab AI logs bridge: temporary (1h), owner-token protected overwrite/delete.
const KEY = 'code-qube-apk-logs'; const TTL = 3600; const MAX = 200000;

const ALLOWED_ORIGINS = new Set(['https://run8085.vercel.app']);
function corsHeaders(request) {
  const origin = request?.headers?.get('origin') || '';
  const ok = ALLOWED_ORIGINS.has(origin) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
  const h = { 'vary': 'Origin' };
  if (ok) {
    h['access-control-allow-origin'] = origin;
    h['access-control-allow-methods'] = 'GET,POST,DELETE,OPTIONS';
    h['access-control-allow-headers'] = 'content-type, authorization, x-owner-token';
    h['access-control-max-age'] = '600';
  }
  return h;
}
function makeResponse(request) {
  return (body, status = 200) => new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...corsHeaders(request) }
  });
}
function clientIp(request) {
  const fwd = request.headers.get('x-forwarded-for') || '';
  return (fwd.split(',')[0].trim() || request.headers.get('x-real-ip') || 'unknown').slice(0, 64);
}
// Cache-backed per-IP rate limit (best-effort; owner-token + TTL are primary).
async function rateLimited(request, scope, limit, windowSec) {
  try {
    const key = `cq-rl:${scope}:${clientIp(request)}:${Math.floor(Date.now() / (windowSec * 1000))}`;
    const n = Number(await getCache().get(key)) || 0;
    if (n >= limit) return true;
    await getCache().set(key, n + 1, { ttl: windowSec });
    return false;
  } catch { return false; }
}
const sha256 = (s) => createHash('sha256').update(String(s)).digest('hex');
function tokenMatches(token, hash) {
  if (!token || !hash) return false;
  const a = Buffer.from(sha256(token)); const b = Buffer.from(hash);
  return a.length === b.length && timingSafeEqual(a, b);
}
const ownerTokenOf = (request, body) =>
  request.headers.get('x-owner-token') || (typeof body?.ownerToken === 'string' ? body.ownerToken : '');

async function current() {
  const x = await getCache().get(KEY);
  if (!x?.expiresAt || x.expiresAt <= Date.now()) return null;
  return x;
}
export async function OPTIONS(request) { return makeResponse(request)({ ok: true }); }
export async function GET(request) {
  const x = await current();
  if (!x) return makeResponse(request)({ active: false });
  const { ownerHash, ...pub } = x;
  return makeResponse(request)({ active: true, ...pub });
}
export async function POST(request) {
  const response = makeResponse(request);
  if (await rateLimited(request, 'apk-post', 30, 3600)) return response({ error: 'Too many log uploads. Wait a while.' }, 429);
  let body; try { body = await request.json(); } catch { return response({ error: 'Bad JSON. Send {name,logs,event}.' }, 400); }
  const logs = typeof body?.logs === 'string' ? body.logs : '';
  if (!logs.trim()) return response({ error: 'logs text is required.' }, 400);
  if (logs.length > MAX) return response({ error: 'Logs too large (max 200000 chars). Send crash section only.' }, 413);
  const existing = await current();
  if (existing?.ownerHash && !tokenMatches(ownerTokenOf(request, body), existing.ownerHash)) {
    return response({ error: 'Logs are already live. Only their creator can replace them — send the x-owner-token from creation, or wait for expiry (1 hour).' }, 409);
  }
  const crash = /FATAL EXCEPTION|AndroidRuntime|Process: .* has died|SIGSEGV|SIGABRT/i.test(logs);
  const ownerToken = randomUUID() + randomUUID();
  const x = { name: String(body?.name || 'APK').slice(0, 200), event: String(body?.event || (crash ? 'crash' : 'log')).slice(0, 100), crash, logs, receivedAt: new Date().toISOString(), expiresAt: Date.now() + TTL * 1000, ownerHash: sha256(ownerToken) };
  await getCache().set(KEY, x, { ttl: TTL, name: 'Temporary APK Lab logs for AI' });
  return response({ active: true, crash, expiresAt: x.expiresAt, chars: logs.length, ownerToken }, 201);
}
export async function DELETE(request) {
  const response = makeResponse(request);
  const existing = await current();
  if (existing?.ownerHash && !tokenMatches(ownerTokenOf(request, null), existing.ownerHash)) {
    return response({ error: 'Only the creator can clear these logs. Send x-owner-token.' }, 403);
  }
  await getCache().delete(KEY);
  return response({ active: false });
}
