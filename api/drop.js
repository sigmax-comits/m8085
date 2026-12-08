import { getCache } from '@vercel/functions';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';

const META_KEY = 'code-qube-drop-meta';
const TTL = 180; // 3 minutes, same as the live link
const MAX_BYTES = 50 * 1024 * 1024; // 50 MB max file
const CHUNK_BYTES = 1 * 1024 * 1024; // raw bytes per chunk; base64 (~1.33 MB) stays under both Vercel's 4.5 MB function body limit and the cache per-item size limit (~2 MB, found by live testing)
const MAX_CHUNKS = Math.ceil(MAX_BYTES / CHUNK_BYTES);
const MAX_ATTEMPTS = 5;

const chunkKey = (id, i) => `code-qube-drop-chunk:${id}:${i}`;
const markKey = (id, i) => `code-qube-drop-mark:${id}:${i}`;

const response = (body, status = 200) => new Response(JSON.stringify(body), {
  status,
  headers: {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET,POST,DELETE,OPTIONS',
    'access-control-allow-headers': 'content-type'
  }
});

const hashPass = (pass, salt) => createHash('sha256').update(salt + ':' + pass).digest('hex');
// The download token is derived from the stored pass hash and the drop id,
// so it never has to be written back into the metadata (writing metadata
// during uploads proved unreliable under parallel chunk uploads).
const downloadTokenFor = (meta) => createHash('sha256').update(meta.passHash + ':' + meta.id).digest('hex');

function passMatches(pass, meta) {
  const a = Buffer.from(hashPass(pass, meta.salt));
  const b = Buffer.from(meta.passHash);
  return a.length === b.length && timingSafeEqual(a, b);
}

const ttlLeft = (meta) => Math.max(1, Math.ceil((meta.expiresAt - Date.now()) / 1000));

async function liveMeta() {
  const meta = await getCache().get(META_KEY);
  if (!meta?.id || !meta?.expiresAt || meta.expiresAt <= Date.now()) return null;
  return meta;
}

async function destroy(meta) {
  if (meta?.id) {
    const jobs = [];
    for (let i = 0; i < (meta.chunks || 0); i++) {
      jobs.push(getCache().delete(chunkKey(meta.id, i)), getCache().delete(markKey(meta.id, i)));
    }
    await Promise.allSettled(jobs);
  }
  await getCache().delete(META_KEY);
}

const publicMeta = (meta) => ({
  active: true,
  name: meta.name,
  type: meta.type,
  size: meta.size,
  chunks: meta.chunks,
  expiresAt: meta.expiresAt,
  attemptsLeft: MAX_ATTEMPTS - (meta.attempts || 0)
});

export async function OPTIONS() { return response({ ok: true }); }

export async function GET(request) {
  const url = new URL(request.url);
  // Chunk download: /api/drop?id=..&i=..&token=..
  if (url.searchParams.has('i')) {
    const meta = await liveMeta();
    if (!meta) return response({ error: 'This drop has expired or does not exist.' }, 404);
    if (url.searchParams.get('id') !== meta.id || url.searchParams.get('token') !== downloadTokenFor(meta)) {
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
  let body;
  try { body = await request.json(); } catch { return response({ error: 'Invalid request.' }, 400); }
  const action = body?.action;

  if (action === 'start') {
    const name = typeof body.name === 'string' ? body.name.slice(0, 200) : '';
    const type = typeof body.type === 'string' ? body.type.slice(0, 120) : 'application/octet-stream';
    const size = Number(body.size);
    const chunks = Number(body.chunks);
    const pass = typeof body.pass === 'string' ? body.pass : '';
    if (!name || !Number.isFinite(size) || size <= 0) return response({ error: 'Choose a file first.' }, 400);
    if (size > MAX_BYTES) return response({ error: 'File is too large. A 3-minute drop can be at most 50 MB.' }, 413);
    if (!Number.isInteger(chunks) || chunks < 1 || chunks > MAX_CHUNKS || chunks !== Math.ceil(size / CHUNK_BYTES)) {
      return response({ error: 'Bad chunk count.' }, 400);
    }
    if (pass.length < 4 || pass.length > 64) return response({ error: 'Set a pass of at least 4 characters.' }, 400);
    const previous = await liveMeta();
    if (previous) await destroy(previous);
    const salt = randomUUID();
    const meta = {
      id: randomUUID(),
      name, type, size, chunks,
      salt,
      passHash: hashPass(pass, salt),
      attempts: 0,
      expiresAt: Date.now() + TTL * 1000
    };
    await getCache().set(META_KEY, meta, { ttl: TTL, name: 'Temporary CODE QUBE file drop' });
    return response({ id: meta.id, expiresAt: meta.expiresAt, chunkBytes: CHUNK_BYTES }, 201);
  }

  if (action === 'chunk') {
    const meta = await liveMeta();
    if (!meta || body.id !== meta.id) return response({ error: 'This drop has expired. Start again.' }, 404);
    const i = Number(body.index);
    const data = typeof body.data === 'string' ? body.data : '';
    if (!Number.isInteger(i) || i < 0 || i >= meta.chunks || !data) return response({ error: 'Bad chunk.' }, 400);
    if (data.length > Math.ceil(CHUNK_BYTES * 4 / 3) + 1024) return response({ error: 'Chunk too large.' }, 413);
    // Only the chunk and its tiny marker are written here. The metadata is
    // never rewritten during upload, so parallel chunk uploads cannot
    // clobber each other's view of the drop.
    await getCache().set(chunkKey(meta.id, i), data, { ttl: ttlLeft(meta) });
    await getCache().set(markKey(meta.id, i), '1', { ttl: ttlLeft(meta) });
    return response({ ok: true, chunks: meta.chunks });
  }

  if (action === 'download') {
    const meta = await liveMeta();
    if (!meta) return response({ error: 'This drop has expired or does not exist.' }, 404);
    const pass = typeof body.pass === 'string' ? body.pass : '';
    if (!passMatches(pass, meta)) {
      meta.attempts = (meta.attempts || 0) + 1;
      if (meta.attempts >= MAX_ATTEMPTS) {
        await destroy(meta);
        return response({ error: 'Too many wrong passes. The drop has been destroyed.' }, 403);
      }
      await getCache().set(META_KEY, meta, { ttl: ttlLeft(meta) });
      return response({ error: 'Wrong pass.', attemptsLeft: MAX_ATTEMPTS - meta.attempts }, 401);
    }
    // Completeness is checked from the per-chunk markers, not from a
    // counter in the metadata.
    const marks = await Promise.all(
      Array.from({ length: meta.chunks }, (_, i) => getCache().get(markKey(meta.id, i)))
    );
    const missing = marks.filter((m) => m !== '1').length;
    if (missing > 0) return response({ error: 'The upload is still in progress.', missing }, 409);
    return response({
      active: true,
      id: meta.id,
      token: downloadTokenFor(meta),
      chunks: meta.chunks,
      name: meta.name,
      type: meta.type,
      size: meta.size,
      expiresAt: meta.expiresAt
    });
  }

  return response({ error: 'Unknown action.' }, 400);
}

export async function DELETE() {
  const meta = await liveMeta();
  if (meta) await destroy(meta);
  else await getCache().delete(META_KEY);
  return response({ active: false });
}
