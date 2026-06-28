// Lateral-P455 store. Holds ONLY end-to-end-encrypted data. TEXT keeps its ciphertext in D1; FILES
// keep ciphertext in R2 + their encrypted metadata (name/type/size) in the `ct` column — so the
// server never learns filenames either. Per-owner rate limit; per-item expiry + burn-after-read.
const json = (o, s = 200) =>
  new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } })

const RATE_PER_MIN = 30
const WEEK_MS = 7 * 864e5

export async function ensure(env) {
  await env.DB.prepare(
    'CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, owner TEXT, salt TEXT, iv TEXT, ct TEXT, created_at INTEGER)'
  ).run()
  for (const col of ['kind TEXT', 'name TEXT', 'mime TEXT', 'size INTEGER', 'r2key TEXT', 'expire_at INTEGER', 'burn INTEGER']) {
    try { await env.DB.prepare('ALTER TABLE messages ADD COLUMN ' + col).run() } catch { /* column already exists */ }
  }
}

export async function rateLimited(env, owner) {
  const row = await env.DB.prepare('SELECT COUNT(*) AS n FROM messages WHERE owner = ?1 AND created_at > ?2')
    .bind(owner, Date.now() - 60000).first()
  return !!(row && row.n >= RATE_PER_MIN)
}

// expire_at from a client ttl (seconds, capped at 7 days). Burn items get a 1-day safety net in case
// they're never opened.
export function expiryAt(ttl, burn) {
  const now = Date.now()
  if (burn) return now + 864e5
  const secs = Number(ttl)
  if (secs > 0 && secs <= WEEK_MS / 1000) return now + secs * 1000
  return now + WEEK_MS
}

async function purge(env, owner) {
  const now = Date.now()
  const where = 'owner = ?1 AND ((expire_at IS NOT NULL AND expire_at <= ?2) OR (expire_at IS NULL AND created_at < ?3))'
  const { results } = await env.DB.prepare(`SELECT r2key FROM messages WHERE ${where} AND r2key IS NOT NULL`).bind(owner, now, now - WEEK_MS).all()
  for (const r of results || []) { if (r.r2key) { try { await env.FILES.delete(r.r2key) } catch { /* ignore */ } } }
  await env.DB.prepare(`DELETE FROM messages WHERE ${where}`).bind(owner, now, now - WEEK_MS).run()
}

// GET /api/messages → your recent items (text ciphertext, or file row with encrypted metadata)
export async function onRequestGet({ env, data }) {
  await ensure(env)
  const { results } = await env.DB.prepare(
    'SELECT id, kind, name, mime, size, r2key, salt, iv, ct, burn, expire_at, created_at FROM messages WHERE owner = ?1 ORDER BY created_at DESC LIMIT 100'
  ).bind(data.owner).all()
  return json({ owner: data.owner, messages: results || [] })
}

// POST /api/messages { salt, iv, ct, ttl?, burn? } → store one encrypted TEXT message
export async function onRequestPost({ env, data, request }) {
  await ensure(env)
  if (await rateLimited(env, data.owner)) return json({ error: 'Rate limit — give it a moment.' }, 429)
  const b = await request.json().catch(() => null)
  if (!b || !b.ct || !b.iv || !b.salt) return json({ error: 'bad payload' }, 400)
  if (String(b.ct).length > 60000) return json({ error: 'Text too long.' }, 413)
  const id = crypto.randomUUID(); const now = Date.now()
  const burn = b.burn ? 1 : 0
  await env.DB.prepare('INSERT INTO messages (id, owner, kind, salt, iv, ct, burn, expire_at, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)')
    .bind(id, data.owner, 'text', String(b.salt), String(b.iv), String(b.ct), burn, expiryAt(b.ttl, burn), now).run()
  await purge(env, data.owner)
  return json({ ok: true, id, created_at: now })
}

// DELETE /api/messages?id=<id> (one) | ?all=1 (clear all) — also removes R2 blobs
export async function onRequestDelete({ env, data, request }) {
  await ensure(env)
  const u = new URL(request.url)
  if (u.searchParams.get('all')) {
    const { results } = await env.DB.prepare('SELECT r2key FROM messages WHERE owner = ?1 AND r2key IS NOT NULL').bind(data.owner).all()
    for (const r of results || []) { if (r.r2key) { try { await env.FILES.delete(r.r2key) } catch { /* ignore */ } } }
    await env.DB.prepare('DELETE FROM messages WHERE owner = ?1').bind(data.owner).run()
    return json({ ok: true })
  }
  const id = u.searchParams.get('id')
  if (!id) return json({ error: 'no id' }, 400)
  const row = await env.DB.prepare('SELECT r2key FROM messages WHERE owner = ?1 AND id = ?2').bind(data.owner, id).first()
  if (row && row.r2key) { try { await env.FILES.delete(row.r2key) } catch { /* ignore */ } }
  await env.DB.prepare('DELETE FROM messages WHERE owner = ?1 AND id = ?2').bind(data.owner, id).run()
  return json({ ok: true })
}
