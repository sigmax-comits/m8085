import { getCache } from '@vercel/functions';
import { createHash, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
// File Drop: 50 MB max, 3-minute TTL, pass-protected, owner/upload/download tokens.
const META_KEY = 'code-qube-drop-meta';
const TTL = 180;
const MAX_BYTES = 50 * 1024 * 1024;
const CHUNK_BYTES = 1 * 1024 * 1024;
const MAX_CHUNKS = Math.ceil(MAX_BYTES / CHUNK_BYTES);
const MAX_ATTEMPTS = 5;
const chunkKey = (id, i) => `code-qube-drop-chunk:${id}:${i}`;
const markKey = (id, i) => `code-qube-drop-mark:${id}:${i}`;
const dlKey = (id) => `code-qube-drop-dl:${id}`;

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

const hashPass = (pass, salt) => scryptSync(pass, salt, 32).toString('hex');
function passMatches(pass, meta) {
  try {
    const a = Buffer.from(hashPass(pass, meta.salt)); const b = Buffer.from(meta.passHash);
    return a.length === b.length && timingSafeEqual(a, b);
  } catch { return false; }
}
const ttlLeft = (meta) => Math.max(1, Math.ceil((meta.expiresAt - Date.now()) / 1000));
async function liveMeta() {
  const meta = await getCache().get(META_KEY);
  if (!meta?.id || !meta?.expiresAt || meta.expiresAt <= Date.now()) return null;
  return meta;
}
async function destroy(meta) {
  if (meta?.id) {
    const jobs = [getCache().delete(dlKey(meta.id))];
    for (let i = 0; i < (meta.chunks || 0); i++) jobs.push(getCache().delete(chunkKey(meta.id, i)), getCache().delete(markKey(meta.id, i)));
    await Promise.allSettled(jobs);
  }
  await getCache().delete(META_KEY);
}
// Filename/type/attempts are NOT public; revealed only after correct pass.
const publicMeta = (meta) => ({ active: true, size: meta.size, chunks: meta.chunks, expiresAt: meta.expiresAt });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function OPTIONS(request) { return makeResponse(request)({ ok: true }); }

export async function GET(request) {
  const response = makeResponse(request);
  const url = new URL(request.url);
  if (url.searchParams.has('i')) {
    const meta = await liveMeta();
    if (!meta) return response({ error: 'This drop has expired or does not exist.' }, 404);
    const auth = request.headers.get('authorization') || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    const dlHash = await getCache().get(dlKey(meta.id));
    if (url.searchParams.get('id') !== meta.id || !tokenMatches(token, dlHash)) {
      return response({ error: 'Download not authorised. Enter the pass first.' }, 401);
    }
    const i = Number(url.searchParams.get('i'));
    if (!Number.isInteger(i) || i < 0 || i >= meta.chunks) return response({ error: 'Bad chunk.' }, 400);
    const data = await getCache().get(chunkKey(meta.id, i));
    if (typeof data !== 'string') return response({ error: 'Chunk missing. The drop may have expired.' }, 404);
    return response({ data });
  }
  const meta = await liveMeta();
  if (!meta) return response({ active: false });
  return response(publicMeta(meta));
}

export async function POST(request) {
  const response = makeResponse(request);
  let body;
  try { body = await request.json(); } catch { return response({ error: 'Invalid request.' }, 400); }
  const action = body?.action;

  if (action === 'start') {
    if (await rateLimited(request, 'drop-start', 6, 600)) return response({ error: 'Too many drops. Wait a few minutes.' }, 429);
    const name = (typeof body.name === 'string' ? body.name : '').replace(/[\\/\u0000-\u001f\u007f]/g, '_').slice(0, 200);
    const rawType = typeof body.type === 'string' ? body.type.slice(0, 120) : '';
    const type = /^[\w.+-]+\/[\w.+-]+$/.test(rawType) ? rawType : 'application/octet-stream';
    const size = Number(body.size); const chunks = Number(body.chunks);
    const pass = typeof body.pass === 'string' ? body.pass : '';
    if (!name || !Number.isFinite(size) || size <= 0) return response({ error: 'Choose a file first.' }, 400);
    if (size > MAX_BYTES) return response({ error: 'File is too large. A 3-minute drop can be at most 50 MB.' }, 413);
    if (!Number.isInteger(chunks) || chunks < 1 || chunks > MAX_CHUNKS || chunks !== Math.ceil(size / CHUNK_BYTES)) return response({ error: 'Bad chunk count.' }, 400);
    if (pass.length < 8 || pass.length > 64) return response({ error: 'Set a pass of at least 8 characters.' }, 400);
    const previous = await liveMeta();
    if (previous) {
      if (previous.ownerHash && !tokenMatches(ownerTokenOf(request, body), previous.ownerHash)) {
        return response({ error: 'A drop is already live. Only its creator can replace it — wait for it to expire (max 3 minutes).' }, 409);
      }
      await destroy(previous);
    }
    const salt = randomUUID();
    const ownerToken = randomUUID() + randomUUID();
    const uploadToken = randomUUID() + randomUUID();
    const meta = { id: randomUUID(), name, type, size, chunks, salt, passHash: hashPass(pass, salt), attempts: 0, expiresAt: Date.now() + TTL * 1000, ownerHash: sha256(ownerToken), uploadHash: sha256(uploadToken) };
    await getCache().set(META_KEY, meta, { ttl: TTL, name: 'Temporary CODE QUBE file drop' });
    return response({ id: meta.id, expiresAt: meta.expiresAt, chunkBytes: CHUNK_BYTES, ownerToken, uploadToken }, 201);
  }

  if (action === 'chunk') {
    const meta = await liveMeta();
    if (!meta || body.id !== meta.id) return response({ error: 'This drop has expired. Start again.' }, 404);
    if (meta.uploadHash && !tokenMatches(typeof body.uploadToken === 'string' ? body.uploadToken : '', meta.uploadHash)) {
      return response({ error: 'Upload not authorised.' }, 401);
    }
    const i = Number(body.index);
    const data = typeof body.data === 'string' ? body.data : '';
    if (!Number.isInteger(i) || i < 0 || i >= meta.chunks || !data) return response({ error: 'Bad chunk.' }, 400);
    if (data.length > Math.ceil(CHUNK_BYTES * 4 / 3) + 1024) return response({ error: 'Chunk too large.' }, 413);
    if (!/^[A-Za-z0-9+/=]+$/.test(data)) return response({ error: 'Bad chunk encoding.' }, 400);
    await getCache().set(chunkKey(meta.id, i), data, { ttl: ttlLeft(meta) });
    await getCache().set(markKey(meta.id, i), '1', { ttl: ttlLeft(meta) });
    return response({ ok: true, chunks: meta.chunks });
  }

  if (action === 'download') {
    if (await rateLimited(request, 'drop-download', 10, 600)) return response({ error: 'Too many download attempts. Wait a few minutes.' }, 429);
    const meta = await liveMeta();
    if (!meta) return response({ error: 'This drop has expired or does not exist.' }, 404);
    const pass = typeof body.pass === 'string' ? body.pass : '';
    if (!passMatches(pass, meta)) {
      await sleep(700);
      meta.attempts = (meta.attempts || 0) + 1;
      if (meta.attempts >= MAX_ATTEMPTS) {
        await destroy(meta);
        return response({ error: 'Too many wrong passes. The drop has been destroyed.', attemptsLeft: 0 }, 403);
      }
      await getCache().set(META_KEY, meta, { ttl: ttlLeft(meta) });
      return response({ error: 'Wrong pass.', attemptsLeft: MAX_ATTEMPTS - meta.attempts }, 401);
    }
    const marks = await Promise.all(Array.from({ length: meta.chunks }, (_, i) => getCache().get(markKey(meta.id, i))));
    const missing = marks.filter((m) => m !== '1').length;
    if (missing > 0) return response({ error: 'The upload is still in progress.', missing }, 409);
    const token = randomUUID() + randomUUID();
    await getCache().set(dlKey(meta.id), sha256(token), { ttl: ttlLeft(meta) });
    return response({ active: true, id: meta.id, token, chunks: meta.chunks, name: meta.name, type: meta.type, size: meta.size, expiresAt: meta.expiresAt });
  }
  return response({ error: 'Unknown action.' }, 400);
}

export async function DELETE(request) {
  const response = makeResponse(request);
  const meta = await liveMeta();
  if (meta?.ownerHash && !tokenMatches(ownerTokenOf(request, null), meta.ownerHash)) {
    return response({ error: 'Only the creator can delete this drop.' }, 403);
  }
  if (meta) await destroy(meta); else await getCache().delete(META_KEY);
  return response({ active: false });
}
