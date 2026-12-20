import { getCache } from '@vercel/functions';

// Temporary live share: a link, any text, or both together.
// Single slot, 180s TTL — same pattern as api/drop.js.
const KEY = 'code-qube-live-link';
const TTL = 180; // 3 minutes
const MAX_TEXT = 10000;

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

const publicState = (x) => ({
  active: true,
  kind: x.url && x.text ? 'both' : (x.text ? 'text' : 'link'),
  url: x.url || null,
  text: x.text || null,
  expiresAt: x.expiresAt
});

async function live() {
  const x = await getCache().get(KEY);
  if (!x?.expiresAt || x.expiresAt <= Date.now() || (!x.url && !x.text)) return null;
  return x;
}

export async function OPTIONS() { return response({ ok: true }); }

export async function GET() {
  const x = await live();
  return response(x ? publicState(x) : { active: false });
}

export async function POST(request) {
  let body;
  try { body = await request.json(); } catch { return response({ error: 'Bad request.' }, 400); }

  let url = typeof body?.url === 'string' ? body.url.trim() : '';
  let text = typeof body?.text === 'string' ? body.text.trim() : '';
  // Accept a single {content} field too: a lone URL becomes a link,
  // anything else becomes text.
  if (!url && !text && typeof body?.content === 'string') {
    const c = body.content.trim();
    if (/^https?:\/\/\S+$/.test(c)) url = c; else text = c;
  }
  if (url && !/^https?:\/\//i.test(url)) url = 'https://' + url;
  if (url) {
    let parsed;
    try { parsed = new URL(url); } catch { return response({ error: 'Enter a valid link.' }, 400); }
    if (!['http:', 'https:'].includes(parsed.protocol)) {
      return response({ error: 'Only http / https links.' }, 400);
    }
    url = parsed.href;
    if (url.length > 2048) return response({ error: 'Link is too long.' }, 413);
  }
  if (text.length > MAX_TEXT) return response({ error: `Text is too long (max ${MAX_TEXT} characters).` }, 413);
  if (!url && !text) return response({ error: 'Add a link, text, or both first.' }, 400);

  const x = { url: url || null, text: text || null, expiresAt: Date.now() + TTL * 1000 };
  await getCache().set(KEY, x, { ttl: TTL, name: 'Temporary CODE QUBE live share' });
  return response(publicState(x), 201);
}

export async function DELETE() {
  await getCache().delete(KEY);
  return response({ active: false });
}
