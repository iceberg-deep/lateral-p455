// SECURITY GATE (root middleware — runs on EVERY request, page + API). Until per-identity Cloudflare
// Access is set up, the whole app is locked behind one secret token (env GATE_TOKEN). A device
// unlocks ONCE by opening /?k=<token> (sets a 1-year HttpOnly cookie); after that the token rides
// along automatically. Any request without a valid token gets 403 — so only your devices get in.
// (Disabled only if GATE_TOKEN is unset, e.g. local dev.)
function parseCookies(h) {
  const out = {}
  ;(h || '').split(';').forEach((p) => { const i = p.indexOf('='); if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()) })
  return out
}
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  let r = 0
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return r === 0
}
export async function onRequest(context) {
  const { request, env, next } = context
  // On a host protected by Cloudflare Access (set ACCESS_HOST in your config — comma-separated for
  // several), Cloudflare authenticates at the edge and sets the headers below, stripping any spoofed
  // value — so Access IS the login and we skip the token gate there. Other hosts (e.g. the raw
  // *.pages.dev URL) still require the gate token.
  const accessHosts = (env.ACCESS_HOST || '').split(',').map((s) => s.trim()).filter(Boolean)
  if (accessHosts.includes(new URL(request.url).hostname) && (request.headers.get('Cf-Access-Jwt-Assertion') || request.headers.get('Cf-Access-Authenticated-User-Email'))) return next()
  const token = (env.GATE_TOKEN || '').trim() // trim: piped secrets can pick up a trailing newline
  if (!token) return next() // gate disabled when unset (local dev only)

  const url = new URL(request.url)
  // Unlock: /?k=<token> -> set cookie, then redirect to a clean URL
  const k = url.searchParams.get('k')
  if (k && safeEqual(k, token)) {
    url.searchParams.delete('k')
    return new Response(null, {
      status: 302,
      headers: {
        Location: url.pathname + url.search + url.hash,
        'Set-Cookie': `lp_gate=${encodeURIComponent(token)}; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Lax`,
        'cache-control': 'no-store',
      },
    })
  }
  const cookies = parseCookies(request.headers.get('Cookie'))
  if (cookies.lp_gate && safeEqual(cookies.lp_gate, token)) return next()
  if (safeEqual(request.headers.get('x-lp-gate') || '', token)) return next()

  return new Response('🔒 Lateral-P455 — access denied. Open your private unlock link on this device.', {
    status: 403,
    headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
  })
}
