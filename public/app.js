const $ = (id) => document.getElementById(id)
const enc = new TextEncoder(), dec = new TextDecoder()
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0))
const PASS_KEY = 'lp455.pass'
const SECURE_KEY = 'lp455.secure'
const TTL_KEY = 'lp455.ttl'
const ALIAS_KEY = 'lp455.alias'
const MAX_CHARS = 20000
const MAX_FILE = 25 * 1024 * 1024
const THUMB_MAX = 6 * 1024 * 1024 // auto-render image thumbnails up to this size
const SEND_GAP = 700
const IDLE_MS = 15 * 60 * 1000
const ITER = 600000, ITER_OLD = 150000 // bumped KDF; fall back to old cost so existing items still open
let passphrase = localStorage.getItem(PASS_KEY) || ''
let alias = localStorage.getItem(ALIAS_KEY) || '' // this device's name (e.g. Laptop) — encrypted into each item

// ---- End-to-end crypto (AES-256-GCM, key from your passphrase via PBKDF2). Plaintext + passphrase
// never leave the device — the server only ever sees salt / iv / ciphertext. ----
const keyCache = new Map()
async function deriveKey(salt, iterations) {
  const ck = b64(salt) + '|' + iterations
  if (keyCache.has(ck)) return keyCache.get(ck)
  const base = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey'])
  const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
  keyCache.set(ck, key)
  return key
}
let sessionSalt = null
function freshSalt() { if (!sessionSalt) sessionSalt = crypto.getRandomValues(new Uint8Array(16)); return sessionSalt }
async function encStr(text) {
  const salt = freshSalt(), key = await deriveKey(salt, ITER)
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(text))
  return { salt: b64(salt), iv: b64(iv), ct: b64(ct) }
}
async function encBytes(buf) {
  const salt = freshSalt(), key = await deriveKey(salt, ITER)
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, buf)
  return { salt: b64(salt), iv: b64(iv), ct } // ct is an ArrayBuffer
}
// Decrypt with the new cost first, fall back to the old one (so messages from before the bump open).
async function dec_(saltB64, ivB64, ctBuf) {
  for (const it of [ITER, ITER_OLD]) {
    try { const key = await deriveKey(unb64(saltB64), it); return await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(ivB64) }, key, ctBuf) } catch { /* try next */ }
  }
  throw new Error('decrypt failed')
}
const decBytes = async (m, ctBuf) => dec_(m.salt, m.iv, ctBuf)
async function decMeta(m) { const j = JSON.parse(m.ct); return JSON.parse(dec.decode(await dec_(m.salt, j.iv, unb64(j.ct)))) }

// ---- api ----
const api = {
  list: () => fetch('/api/messages', { headers: { accept: 'application/json' } }).then((r) => r.json()),
  sendText: (m) => fetch('/api/messages', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(m) }).then((r) => r.json()),
  sendFile: (qs, body) => fetch('/api/file?' + qs, { method: 'POST', headers: { 'content-type': 'application/octet-stream' }, body }).then((r) => r.json()),
  getFile: (key) => fetch('/api/file?key=' + encodeURIComponent(key)),
  del: (id) => fetch('/api/messages?id=' + encodeURIComponent(id), { method: 'DELETE' }),
  clear: () => fetch('/api/messages?all=1', { method: 'DELETE' }),
}

// ---- settings (retention) ----
const TTLS = [['burn', 'Delete after read'], ['3600', '1 hour'], ['86400', '1 day'], ['604800', '7 days (max)']]
const ttlPref = () => localStorage.getItem(TTL_KEY) || '604800'
function ttlPayload() { const v = ttlPref(); return v === 'burn' ? { burn: 1 } : { ttl: Number(v) } }
function ttlQuery() { const v = ttlPref(); return v === 'burn' ? 'burn=1' : 'ttl=' + Number(v) }

// ---- app lock ----
let idleTimer = null
const secureMode = () => localStorage.getItem(SECURE_KEY) === '1'
function resetIdle() { clearTimeout(idleTimer); if (secureMode() && passphrase) idleTimer = setTimeout(lock, IDLE_MS) }
function lock() { passphrase = ''; keyCache.clear(); sessionSalt = null; lastSig = ''; clearTimeout(idleTimer); showLock() }

// ---- ui helpers ----
let lastSig = ''
let lastSend = 0
function toast(msg) { const t = $('toast'); t.textContent = msg; t.classList.remove('hidden'); clearTimeout(toast._t); toast._t = setTimeout(() => t.classList.add('hidden'), 2400) }
function fmtTime(ts) { return new Date(ts).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }) }
function fmtSize(n) { n = Number(n) || 0; if (n < 1024) return n + ' B'; if (n < 1048576) return (n / 1024).toFixed(0) + ' KB'; return (n / 1048576).toFixed(1) + ' MB' }
function escapeHtml(s) { return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])) }
function linkify(s) { return escapeHtml(s).replace(/(https?:\/\/[^\s<]+[^\s<.,;:!?)])/g, (u) => `<a href="${u}" target="_blank" rel="noreferrer">${u}</a>`) }
const URL_RE = /(https?:\/\/[^\s<]+[^\s<.,;:!?)])/
// Text payloads: a plain string (legacy) or an LPMSG1:JSON object {t,p,a} (text, link-preview, sender alias).
async function decTextItem(m) {
  const pt = dec.decode(await dec_(m.salt, m.iv, unb64(m.ct)))
  if (pt.startsWith('LPMSG1:')) { try { const o = JSON.parse(pt.slice(7)); return { t: o.t || '', p: o.p || null, a: o.a || '' } } catch { /* fall through */ } }
  return { t: pt, p: null, a: '' }
}
function previewCard(p) {
  const card = document.createElement('a'); card.className = 'preview'; card.href = p.url; card.target = '_blank'; card.rel = 'noreferrer'
  if (p.image) { const im = document.createElement('img'); im.className = 'previmg'; im.src = p.image; im.referrerPolicy = 'no-referrer'; im.loading = 'lazy'; im.onerror = () => im.remove(); card.appendChild(im) }
  const tx = document.createElement('div'); tx.className = 'prevtext'
  const tt = document.createElement('div'); tt.className = 'prevtitle'; tt.textContent = p.title || p.url
  const ds = document.createElement('div'); ds.className = 'prevdesc'; ds.textContent = p.desc || ''
  const st = document.createElement('div'); st.className = 'prevsite'; st.textContent = p.site || ''
  tx.append(tt, ds, st); card.appendChild(tx)
  return card
}
function showLock() {
  $('aliasInput').value = alias
  $('lock').classList.remove('hidden'); $('main').classList.add('hidden')
  setTimeout(() => (alias ? $('passInput') : $('aliasInput')).focus(), 50)
}
function showMain() {
  $('lock').classList.add('hidden'); $('main').classList.remove('hidden')
  $('who').textContent = alias
  if (window._shared) { $('text').value = window._shared.slice(0, MAX_CHARS); window._shared = null; updateCount() }
  resetIdle(); refresh()
}

async function refresh() {
  let data
  try { data = await api.list() } catch { return }
  const now = Date.now()
  const msgs = ((data && data.messages) || []).filter((m) => !(m.expire_at && m.expire_at <= now))
  const sig = msgs.map((m) => m.id).join(',')
  if (sig === lastSig) return
  lastSig = sig
  const list = $('list'); list.innerHTML = ''
  $('empty').classList.toggle('hidden', msgs.length > 0)
  for (const m of msgs) list.appendChild(await renderItem(m))
}

async function renderItem(m) {
  const el = document.createElement('div'); el.className = 'msg'
  const actions = document.createElement('div'); actions.className = 'msgactions'
  const burn = !!m.burn
  const head = document.createElement('div'); head.className = 'msghead' // alias · date, ABOVE the text
  let senderAlias = ''
  const setMeta = () => { head.innerHTML = (senderAlias ? '<b class="who">' + escapeHtml(senderAlias) + '</b> · ' : '') + escapeHtml(fmtTime(m.created_at)) + (burn ? ' · 🔥' : '') }
  setMeta()
  el.appendChild(head)

  if (m.kind === 'file') {
    let meta = { name: m.name || 'file', mime: m.mime || '', size: m.size || 0 }
    if (m.ct) { try { meta = await decMeta(m) } catch { meta = { name: '🔒 (locked)', mime: '', size: m.size || 0 } } }
    senderAlias = meta.a || ''; setMeta()
    const isImg = /^image\//.test(meta.mime)
    const body = document.createElement('div')
    const showFileRow = () => {
      body.className = 'filerow'
      const nm = document.createElement('span'); nm.className = 'filename'; nm.textContent = meta.name
      const sz = document.createElement('span'); sz.className = 'filesize'; sz.textContent = fmtSize(meta.size)
      body.replaceChildren(document.createTextNode((isImg ? '🖼️ ' : '📎 ')), nm, sz)
    }
    const loadImage = async () => {
      try {
        const r = await api.getFile(m.r2key); if (!r.ok) throw 0
        const pt = await decBytes(m, await r.arrayBuffer())
        const url = URL.createObjectURL(new Blob([pt], { type: meta.mime }))
        const img = document.createElement('img'); img.className = 'thumb'; img.src = url; img.alt = meta.name
        img.onclick = () => window.open(url, '_blank')
        body.replaceChildren(img)
        if (burn) { await api.del(m.id); lastSig = '' }
      } catch { toast('Can’t open — wrong passphrase?') }
    }
    showFileRow()
    el.appendChild(body)
    if (isImg && !burn && meta.size && meta.size <= THUMB_MAX) { loadImage() }
    else if (isImg && (burn || meta.size > THUMB_MAX)) {
      const rev = document.createElement('button'); rev.className = 'mini'; rev.textContent = burn ? '🔥 Reveal image (burns)' : 'Show image'
      rev.onclick = () => { rev.remove(); loadImage() }; actions.appendChild(rev)
    }
    const dl = document.createElement('button'); dl.className = 'mini'; dl.textContent = burn ? '🔥 Download (burns)' : 'Download'
    dl.onclick = async () => {
      dl.disabled = true; const p = dl.textContent; dl.textContent = 'Decrypting…'
      try {
        const r = await api.getFile(m.r2key); if (!r.ok) throw 0
        const pt = await decBytes(m, await r.arrayBuffer())
        const url = URL.createObjectURL(new Blob([pt], { type: meta.mime || 'application/octet-stream' }))
        const a = document.createElement('a'); a.href = url; a.download = meta.name || 'file'; document.body.appendChild(a); a.click(); a.remove()
        setTimeout(() => URL.revokeObjectURL(url), 15000)
        if (burn) { await api.del(m.id); lastSig = ''; refresh() }
      } catch { toast('Can’t open — wrong passphrase?') }
      finally { dl.disabled = false; dl.textContent = p }
    }
    actions.appendChild(dl)
  } else {
    const body = document.createElement('div'); body.className = 'msgtext'
    const paint = (item) => {
      senderAlias = item.a || ''; setMeta()
      body.innerHTML = linkify(item.t)
      if (item.p) body.after(previewCard(item.p))
      const copy = document.createElement('button'); copy.className = 'mini'; copy.textContent = 'Copy'
      copy.onclick = async () => { try { await navigator.clipboard.writeText(item.t); toast('Copied') } catch { toast('Copy blocked') } }
      actions.appendChild(copy)
    }
    if (burn) {
      const rev = document.createElement('button'); rev.className = 'mini burnbtn'; rev.textContent = '🔥 Tap to reveal (deletes after)'
      rev.onclick = async () => { try { const item = await decTextItem(m); rev.remove(); paint(item); await api.del(m.id); lastSig = '' } catch { body.textContent = '🔒 Can’t decrypt'; body.classList.add('err') } }
      body.appendChild(rev); el.appendChild(body)
    } else {
      el.appendChild(body)
      try { paint(await decTextItem(m)) } catch { body.textContent = '🔒 Can’t decrypt — different passphrase on this device?'; body.classList.add('err') }
    }
  }

  const del = document.createElement('button'); del.className = 'mini'; del.textContent = 'Delete'
  del.onclick = async () => { await api.del(m.id); lastSig = ''; refresh() }
  actions.appendChild(del)
  el.appendChild(actions)
  return el
}

function updateCount() { const n = $('text').value.length; const c = $('counter'); c.textContent = n.toLocaleString() + ' / ' + MAX_CHARS.toLocaleString(); c.classList.toggle('over', n >= MAX_CHARS) }

async function send() {
  const ta = $('text'), text = ta.value
  if (!text.trim()) return
  if (text.length > MAX_CHARS) { $('sendHint').textContent = 'Too long — under ' + MAX_CHARS.toLocaleString() + ' characters.'; return }
  if (Date.now() - lastSend < SEND_GAP) { toast('Easy — one at a time.'); return }
  lastSend = Date.now(); $('sendBtn').disabled = true; $('sendHint').textContent = ''
  try {
    let preview = null
    const um = text.match(URL_RE)
    if (um) {
      $('sendHint').textContent = 'Fetching link preview…'
      try { const pv = await fetch('/api/unfurl?url=' + encodeURIComponent(um[0])).then((r) => r.json()); if (pv && (pv.title || pv.image)) preview = pv } catch { /* no preview */ }
      $('sendHint').textContent = ''
    }
    const plain = 'LPMSG1:' + JSON.stringify({ t: text, p: preview, a: alias })
    const r = await api.sendText({ ...(await encStr(plain)), ...ttlPayload() })
    if (r && r.ok) { ta.value = ''; updateCount(); toast('Passed ✓'); lastSig = ''; refresh() } else { $('sendHint').textContent = (r && r.error) || 'Send failed' }
  } catch (e) { $('sendHint').textContent = 'Error: ' + (e.message || e) } finally { $('sendBtn').disabled = false; resetIdle() }
}

async function sendFile(file) {
  if (!file) return
  if (file.size > MAX_FILE) { $('sendHint').textContent = 'File too big — 25 MB max.'; return }
  if (Date.now() - lastSend < SEND_GAP) { toast('Easy — one at a time.'); return }
  lastSend = Date.now(); $('fileBtn').disabled = true; const prev = $('fileBtn').textContent; $('fileBtn').textContent = 'Encrypting…'; $('sendHint').textContent = ''
  try {
    const { salt, iv, ct } = await encBytes(await file.arrayBuffer())
    const metaPlain = JSON.stringify({ name: file.name, mime: file.type || 'application/octet-stream', size: file.size, a: alias })
    const mIv = crypto.getRandomValues(new Uint8Array(12))
    const mCt = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: mIv }, await deriveKey(unb64(salt), ITER), enc.encode(metaPlain))
    const qs = new URLSearchParams({ salt, iv, miv: b64(mIv), meta: b64(mCt) }).toString() + '&' + ttlQuery()
    const r = await api.sendFile(qs, ct)
    if (r && r.ok) { toast('File passed ✓'); lastSig = ''; refresh() } else { $('sendHint').textContent = (r && r.error) || 'Upload failed' }
  } catch (e) { $('sendHint').textContent = 'Error: ' + (e.message || e) } finally { $('fileBtn').disabled = false; $('fileBtn').textContent = prev; resetIdle() }
}

// ---- settings panel ----
function buildSettings() {
  const sel = $('ttlSelect')
  sel.innerHTML = ''
  for (const [v, label] of TTLS) { const o = document.createElement('option'); o.value = v; o.textContent = label; sel.appendChild(o) }
  sel.value = ttlPref()
  sel.onchange = () => { localStorage.setItem(TTL_KEY, sel.value); toast('Default expiry: ' + (TTLS.find((t) => t[0] === sel.value) || [, sel.value])[1]) }
  const a = $('aliasSetting'); a.value = alias
  a.oninput = () => { alias = a.value.trim(); localStorage.setItem(ALIAS_KEY, alias); $('who').textContent = alias }
}

// ---- wire up ----
$('unlockBtn').onclick = () => {
  const v = $('passInput').value.trim()
  if (!v) { $('lockHint').textContent = 'Enter a passphrase.'; return }
  alias = $('aliasInput').value.trim(); localStorage.setItem(ALIAS_KEY, alias)
  const secure = $('secure').checked
  localStorage.setItem(SECURE_KEY, secure ? '1' : '')
  if (secure) localStorage.removeItem(PASS_KEY); else localStorage.setItem(PASS_KEY, v)
  passphrase = v; keyCache.clear(); sessionSalt = null; lastSig = ''
  $('passInput').value = ''; $('lockHint').textContent = ''; showMain()
}
$('passInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('unlockBtn').click() })
$('aliasInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') $('passInput').focus() })
$('lockBtn').onclick = lock
$('settingsBtn').onclick = () => $('settings').classList.toggle('hidden')
$('sendBtn').onclick = send
$('text').addEventListener('input', () => { updateCount(); resetIdle() })
$('text').addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); send() } })
$('pasteBtn').onclick = async () => { try { const t = await navigator.clipboard.readText(); if (t) { $('text').value = t.slice(0, MAX_CHARS); updateCount(); toast('Pasted') } } catch { toast('Clipboard blocked — paste by hand') } }
$('fileBtn').onclick = () => $('fileInput').click()
$('fileInput').addEventListener('change', (e) => { const f = e.target.files && e.target.files[0]; e.target.value = ''; sendFile(f) })
$('refreshBtn').onclick = () => { lastSig = ''; refresh() }
$('clearBtn').onclick = async () => { if (confirm('Delete ALL your passed items (text + files)?')) { await api.clear(); lastSig = ''; refresh() } }
$('secure').checked = secureMode()
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && passphrase) { resetIdle(); refresh() } })
document.addEventListener('pointerdown', resetIdle)
document.addEventListener('keydown', resetIdle)
setInterval(() => { if (document.visibilityState === 'visible' && passphrase) refresh() }, 4000)
buildSettings()

// PWA share target
;(function () { const p = new URLSearchParams(location.search); const s = [p.get('title'), p.get('text'), p.get('url')].filter(Boolean).join('\n').trim(); if (s) { window._shared = s; history.replaceState(null, '', location.pathname) } })()

// boot
if (passphrase) showMain(); else showLock()
if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {})
