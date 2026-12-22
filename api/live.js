import { getCache } from '@vercel/functions';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
// Temporary live share: link, text, or both. Single slot, 180s TTL.
// Owner-token protected: only the creator can overwrite/delete while live.
const KEY = 'code-qube-live-link';
const TTL = 180;
const MAX_TEXT = 10000;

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

const publicState = (x) => ({
  active: true,
  kind: x.url && x.text ? 'both' : (x.text ? 'text' : 'link'),
  url: x.url || null,
  host: x.url ? (() => { try { return new URL(x.url).host; } catch { return null; } })() : null,
  text: x.text || null,
  expiresAt: x.expiresAt
});
async function live() {
  const x = await getCache().get(KEY);
  if (!x?.expiresAt || x.expiresAt <= Date.now() || (!x.url && !x.text)) return null;
  return x;
}
export async function OPTIONS(request) { return makeResponse(request)({ ok: true }); }
export async function GET(request) {
  const x = await live();
  return makeResponse(request)(x ? publicState(x) : { active: false });
}
export async function POST(request) {
  const response = makeResponse(request);
  if (await rateLimited(request, 'live-post', 12, 600)) return response({ error: 'Too many shares. Wait a few minutes.' }, 429);
  let body;
  try { body = await request.json(); } catch { return response({ error: 'Bad request.' }, 400); }
  let url = typeof body?.url === 'string' ? body.url.trim() : '';
  let text = typeof body?.text === 'string' ? body.text.trim() : '';
  if (!url && !text && typeof body?.content === 'string') {
    const c = body.content.trim();
    if (/^https?:\/\/\S+$/.test(c)) url = c; else text = c;
  }
  if (url && !/^https?:\/\//i.test(url)) url = 'https://' + url;
  if (url) {
    let parsed;
    try { parsed = new URL(url); } catch { return response({ error: 'Enter a valid link.' }, 400); }
    if (!['http:', 'https:'].includes(parsed.protocol)) return response({ error: 'Only http / https links.' }, 400);
    if (parsed.username || parsed.password) return response({ error: 'Links with embedded credentials are not allowed.' }, 400);
    url = parsed.href;
    if (url.length > 2048) return response({ error: 'Link is too long.' }, 413);
  }
  if (text.length > MAX_TEXT) return response({ error: `Text is too long (max ${MAX_TEXT} characters).` }, 413);
  if (!url && !text) return response({ error: 'Add a link, text, or both first.' }, 400);
  const existing = await live();
  if (existing?.ownerHash && !tokenMatches(ownerTokenOf(request, body), existing.ownerHash)) {
    return response({ error: 'A share is already live. Only its creator can replace it — wait for it to expire (max 3 minutes).' }, 409);
  }
  const ownerToken = randomUUID() + randomUUID();
  const x = { url: url || null, text: text || null, expiresAt: Date.now() + TTL * 1000, ownerHash: sha256(ownerToken) };
  await getCache().set(KEY, x, { ttl: TTL, name: 'Temporary CODE QUBE live share' });
  return response({ ...publicState(x), ownerToken }, 201);
}
export async function DELETE(request) {
  const response = makeResponse(request);
  const existing = await live();
  if (existing?.ownerHash && !tokenMatches(ownerTokenOf(request, null), existing.ownerHash)) {
    return response({ error: 'Only the creator can stop this share.' }, 403);
  }
  await getCache().delete(KEY);
  return response({ active: false });
}
