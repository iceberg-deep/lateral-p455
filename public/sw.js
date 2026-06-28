// Lateral-P455 service worker — enables install ("Add to Home screen") + an offline shell.
// NETWORK-FIRST for the app shell, so you always get the latest version when online; the cached copy
// is only a fallback when offline. It NEVER touches /api (your data is dynamic and must stay fresh)
// and never caches non-200 responses (e.g. the gate's 403).
const C = 'lp-v1'
self.addEventListener('install', () => self.skipWaiting())
self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((ks) => Promise.all(ks.filter((k) => k !== C).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  )
})
self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url)
  if (e.request.method !== 'GET' || url.pathname.startsWith('/api/')) return // never cache API / mutations
  e.respondWith(
    fetch(e.request)
      .then((r) => {
        if (r && r.ok && r.type === 'basic') { const copy = r.clone(); caches.open(C).then((c) => c.put(e.request, copy)) }
        return r
      })
      .catch(() => caches.match(e.request).then((r) => r || caches.match('/')))
  )
})
