// Link unfurl for RCS-style previews. The SENDER calls this once at compose time; the resulting
// preview is then encrypted into the message, so the server only sees the URL transiently (never
// stored) and the recipient never re-fetches it. Gated like the rest of /api.
const json = (o) => new Response(JSON.stringify(o), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } })
const BLOCK = /^(localhost$|127\.|10\.|192\.168\.|169\.254\.|0\.|::1$|172\.(1[6-9]|2\d|3[01])\.)/i

export async function onRequestGet({ request }) {
  const target = new URL(request.url).searchParams.get('url')
  if (!target) return json({})
  let u
  try { u = new URL(target) } catch { return json({}) }
  if (!/^https?:$/.test(u.protocol) || BLOCK.test(u.hostname)) return json({}) // basic SSRF guard
  try {
    const signal = typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(4500) : undefined
    const r = await fetch(u.toString(), { redirect: 'follow', signal, headers: { 'user-agent': 'Mozilla/5.0 (compatible; LateralPass/1.0 link-preview)', accept: 'text/html' } })
    if (!r.ok) return json({ url: u.toString(), site: u.hostname })
    if (!/text\/html/i.test(r.headers.get('content-type') || '')) return json({ url: u.toString(), site: u.hostname })
    const html = (await r.text()).slice(0, 600000)
    const grab = (re) => { const x = html.match(re); return x ? x[1].trim() : '' }
    const meta = (prop) =>
      grab(new RegExp(`<meta[^>]+(?:property|name)=["']${prop}["'][^>]+content=["']([^"']*)["']`, 'i')) ||
      grab(new RegExp(`<meta[^>]+content=["']([^"']*)["'][^>]+(?:property|name)=["']${prop}["']`, 'i'))
    const ent = (s) => s.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0?39;|&#x27;/gi, "'").replace(/&#0?38;/g, '&')
    let image = meta('og:image') || meta('twitter:image') || meta('twitter:image:src')
    if (image && image.startsWith('//')) image = u.protocol + image
    else if (image && image.startsWith('/')) image = u.origin + image
    const title = meta('og:title') || meta('twitter:title') || grab(/<title[^>]*>([^<]+)<\/title>/i)
    const desc = meta('og:description') || meta('twitter:description') || meta('description')
    return json({ url: u.toString(), site: u.hostname.replace(/^www\./, ''), title: ent(title).slice(0, 200), desc: ent(desc).slice(0, 300), image: (image || '').slice(0, 600) })
  } catch {
    return json({ url: u.toString(), site: u.hostname })
  }
}
