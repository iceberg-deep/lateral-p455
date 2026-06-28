// Encrypted file transfer. The client encrypts BOTH the file bytes (→ R2) AND the metadata
// (name/type/size, → the `ct` column) in the browser, so the server never sees the filename or
// contents. Per-item expiry + burn-after-read supported.
import { ensure, rateLimited, expiryAt } from './messages.js'

const json = (o, s = 200) =>
  new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } })

const MAX_BYTES = 27_000_000 // ~25 MB + GCM overhead

// POST /api/file?salt=&iv=&miv=&meta=&ttl=&burn=   (body = encrypted file bytes)
//   salt/iv  = decrypt the file body (in R2);  miv/meta = encrypted {name,mime,size} (stored in ct)
export async function onRequestPost({ env, data, request }) {
  await ensure(env)
  if (await rateLimited(env, data.owner)) return json({ error: 'Rate limit — give it a moment.' }, 429)
  const u = new URL(request.url)
  const salt = u.searchParams.get('salt'), iv = u.searchParams.get('iv')
  const miv = u.searchParams.get('miv'), meta = u.searchParams.get('meta')
  if (!salt || !iv || !miv || !meta) return json({ error: 'bad payload' }, 400)
  const bytes = await request.arrayBuffer()
  if (bytes.byteLength > MAX_BYTES) return json({ error: 'File too large (25 MB max).' }, 413)
  const key = data.owner + '/' + crypto.randomUUID()
  await env.FILES.put(key, bytes)
  const id = crypto.randomUUID(), now = Date.now()
  const burn = u.searchParams.get('burn') ? 1 : 0
  await env.DB.prepare('INSERT INTO messages (id, owner, kind, salt, iv, ct, r2key, burn, expire_at, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)')
    .bind(id, data.owner, 'file', salt, iv, JSON.stringify({ iv: miv, ct: meta }), key, burn, expiryAt(u.searchParams.get('ttl'), burn), now).run()
  return json({ ok: true, id })
}

// GET /api/file?key=<r2key> → the encrypted bytes (client decrypts). Scoped to your own files.
export async function onRequestGet({ env, data, request }) {
  const key = new URL(request.url).searchParams.get('key')
  if (!key || !key.startsWith(data.owner + '/')) return json({ error: 'not found' }, 404)
  const obj = await env.FILES.get(key)
  if (!obj) return json({ error: 'not found' }, 404)
  return new Response(obj.body, { headers: { 'content-type': 'application/octet-stream', 'cache-control': 'no-store' } })
}
