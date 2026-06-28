// Auth: Lateral-P455 sits behind Cloudflare Access (your Google login). Access verifies the user and
// sets the authenticated-email header, which we use as the per-account "owner" so you only ever see
// your own messages. Local dev (no Access) falls back to a dev identity. Even if auth were bypassed,
// the server only ever holds end-to-end-encrypted blobs it cannot read.
function emailFromJwt(jwt) {
  try { const p = JSON.parse(atob(jwt.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))); return p.email || '' } catch { return '' }
}
export async function onRequest(context) {
  const { request, env, next, data } = context
  let email = request.headers.get('Cf-Access-Authenticated-User-Email')
  if (!email) { const jwt = request.headers.get('Cf-Access-Jwt-Assertion'); if (jwt) email = emailFromJwt(jwt) }
  data.owner = (email || env.DEV_EMAIL || 'dev@local').toLowerCase()
  return next()
}
