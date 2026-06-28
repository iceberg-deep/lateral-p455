# Lateral‑P455

**Pass text and files between your own devices — phone ↔ laptop — end‑to‑end encrypted.**
Type or share something on one device, pick it up on the other. The server only ever stores
ciphertext it cannot read.

Lateral‑P455 is a tiny, no‑build Progressive Web App on top of Cloudflare Pages. There is no
framework, no bundler, and no database server to run — just static files and a handful of
serverless functions. You can self‑host the whole thing on Cloudflare's free tier in a few minutes.

> The name is a play on "lateral pass" (handing the ball sideways to a teammate) and `P455` = "PASS".

<p align="center"><img src="docs/screenshot.png" alt="Lateral-P455 passing text between a phone and a laptop" width="360"></p>

---

## Table of contents

- [What it does](#what-it-does)
- [How it works](#how-it-works)
  - [Architecture at a glance](#architecture-at-a-glance)
  - [The lifecycle of a message](#the-lifecycle-of-a-message)
  - [The end‑to‑end encryption](#the-endtoend-encryption)
  - [Files](#files)
  - [Link previews](#link-previews)
  - [Device aliases](#device-aliases)
  - [Retention & burn‑after‑read](#retention--burnafterread)
  - [Rate limiting](#rate-limiting)
- [Authentication: three layers](#authentication-three-layers)
- [Setup, start to finish](#setup-start-to-finish)
- [Local development](#local-development)
- [Configuration reference](#configuration-reference)
- [Security notes & limitations](#security-notes--limitations)
- [Project structure](#project-structure)
- [License](#license)

---

## What it does

- **Cross‑device clipboard.** Send text from your laptop, grab it on your phone (and back).
- **End‑to‑end encrypted.** Everything is encrypted in the browser with a key derived from a
  passphrase that **never leaves your device**. The server stores only `{salt, iv, ciphertext}`.
- **Files & images** up to 25 MB — also end‑to‑end encrypted, with the **filename hidden** from the
  server. Images render as inline thumbnails.
- **Clickable links** and **rich link previews** (title / description / image), RCS‑style.
- **Device aliases** so you can tell which device sent what ("Laptop" vs "Phone").
- **Auto‑expiry** you choose per item: delete‑after‑read, 1 hour, 1 day, or 7 days (max).
- **Installable** to your home screen (PWA) and wired into the Android/Chrome **Share sheet**.
- **App lock** — optional "extra security" mode that doesn't persist the passphrase and locks on idle.

---

## How it works

### Architecture at a glance

```
   ┌───────────────────────────┐         ┌──────────────────────────────────────────┐
   │  Your device (browser)    │         │  Cloudflare Pages (your account)           │
   │                           │         │                                            │
   │  public/  (the PWA)       │  HTTPS  │  functions/ (serverless, runs at the edge) │
   │  • index.html / style.css ├────────►│  • _middleware.js     → gate / Access check│
   │  • app.js  (Web Crypto)   │         │  • api/_middleware.js → sets per‑user owner│
   │                           │         │  • api/messages.js    → text store + purge │
   │  Encrypts + decrypts      │         │  • api/file.js        → file store (R2)     │
   │  EVERYTHING locally.      │         │  • api/unfurl.js      → link preview fetch  │
   └───────────────────────────┘         │                                            │
                                         │   D1 (SQL)  ──► {owner, salt, iv, ct, ...}  │
                                         │   R2 (blob) ──► encrypted file bytes        │
                                         └──────────────────────────────────────────┘
```

The key idea: **the server is a dumb mailbox.** It authenticates *who you are* (so you only see your
own items) and stores opaque encrypted blobs. It never has the passphrase and cannot read content.

### The lifecycle of a message

1. **You type text and hit Enter.** `app.js` derives an AES‑GCM key from your passphrase (PBKDF2),
   encrypts the text, and `POST`s `{salt, iv, ciphertext, ttl}` to `/api/messages`.
2. **The server stores the blob** in D1, tagged with your `owner` id (see
   [authentication](#authentication-three-layers)) and an expiry timestamp. It never sees plaintext.
3. **Your other device polls** `/api/messages` every few seconds (and on focus). It receives the
   list of blobs that belong to you.
4. **That device decrypts locally** with the same passphrase and renders the message. Done.

There is no websocket and no push server — just a lightweight poll. It feels instant and keeps the
backend trivial.

### The end‑to‑end encryption

All crypto is the browser‑native [Web Crypto API](https://developer.mozilla.org/docs/Web/API/Web_Crypto_API);
there are no crypto dependencies.

- **Key derivation:** `PBKDF2‑HMAC‑SHA‑256`, **600,000 iterations**, over your passphrase, with a
  random 16‑byte salt. (Older items encrypted at 150k iterations still open via an automatic
  fallback, so you can raise the cost over time without breaking history.)
- **Encryption:** `AES‑256‑GCM` with a fresh random 12‑byte IV per item. GCM gives you both secrecy
  and tamper‑detection.
- **What the server sees:** only `salt`, `iv`, and `ciphertext` (base64). Never the passphrase, never
  the plaintext, never the key.
- **Cross‑device reads** work because every device uses the **same passphrase** → same derived key.
  The passphrase is the shared secret; set it identically on each device.

> If you enter the wrong passphrase on a device, items show "🔒 Can't decrypt" — that's the
> authentication tag failing, exactly as it should.

### Files

- The file **bytes** are AES‑GCM‑encrypted in the browser and uploaded to **R2** (object storage).
- The file **metadata** (name, MIME type, size) is encrypted *separately* and stored in D1, so the
  **server never learns the filename**. The UI shows "file names hidden".
- Images under a size threshold auto‑render as decrypted thumbnails; larger ones and burn items show a
  reveal button. Downloads decrypt in‑browser and save via a temporary object URL.
- Hard cap: 25 MB client‑side (the function rejects anything larger too).

### Link previews

When your message contains a URL, the client calls `/api/unfurl?url=…`. The function fetches the page
**server‑side**, extracts Open Graph / Twitter / `<title>` metadata, and returns `{title, desc, image, site}`.
The client then bundles that preview **inside the encrypted payload**, so the preview is E2E‑encrypted
too — the server forgets it immediately after fetching.

The unfurl endpoint has SSRF guards: HTTP(S) only, blocks private/loopback IP ranges, short timeout,
and a response‑size cap.

### Device aliases

On the unlock screen you give each device a name (e.g. "Laptop", "Phone"). The alias is **encrypted
into every item you send**, so the server never sees it, and each message bubble shows who sent it.
The header shows the current device's name. You can rename a device anytime in **Settings → Device name**
(it applies to future messages; past messages keep the name they were sent under).

### Retention & burn‑after‑read

Every item carries an expiry. In **Settings** you choose the default for new items:

| Option | Behavior |
| --- | --- |
| Delete after read | Removed the moment it's opened/revealed on another device ("burn") |
| 1 hour / 1 day | Server purges it after that window |
| 7 days (max) | The longest an item can live |

Purging happens lazily on read (expired rows are filtered out and deleted), so nothing lingers.

### Rate limiting

Two cheap guardrails so a device can't spam (or get spammed by) the backend:

- **Server:** ~30 writes/minute per `owner` → HTTP 429.
- **Client:** a short throttle between sends.

---

## Authentication: three layers

You can mix and match. **Layer 3 (E2E) is always on and is what protects your content.** Layers 1–2
control *who can reach the app at all*.

**Layer 1 — Gate token (`GATE_TOKEN`).** The simplest lockdown. `functions/_middleware.js` returns
`403` for every request — page *and* API — unless the request carries a secret token. A device
unlocks **once** by opening `https://<your-app>/?k=<token>`; that sets a 1‑year `HttpOnly` cookie and
the token rides along automatically afterward. Great for "just me and my two devices." If `GATE_TOKEN`
is unset, the gate is disabled (use this only for local dev).

**Layer 2 — Cloudflare Access (recommended for real auth / multiple people).** Put your custom domain
behind [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/applications/) (Zero
Trust). Access authenticates users at the edge (Google, GitHub, one‑time PIN, etc.) and injects a
verified identity header. Set `ACCESS_HOST` to that hostname (see config) and the app trusts Access as
the login there and skips the gate token. The authenticated email becomes your **`owner`**, which
scopes every item to you — so different people on the same deployment can't see each other's messages.

**Layer 3 — End‑to‑end passphrase (always on).** Even a fully authenticated server only holds
ciphertext. Your passphrase is the real key and never leaves your devices. See
[the encryption section](#the-endtoend-encryption).

> **`owner` resolution:** `functions/api/_middleware.js` reads the Access email header (or decodes it
> from the Access JWT). With no Access in front, it falls back to `DEV_EMAIL` (local dev) or
> `dev@local`. If you deploy *without* Access and *with* a gate token, everyone who has the token
> shares one `owner` — which is exactly what you want for "my own devices."

---

## Setup, start to finish

### Prerequisites

- A free **[Cloudflare account](https://dash.cloudflare.com/sign-up)**.
- **Node.js 18+** (for `npx wrangler`). Nothing else to install — Wrangler runs via `npx`.

### 1. Get the code

```bash
git clone https://github.com/<you>/lateral-p455.git
cd lateral-p455
npx wrangler login          # opens a browser to authorize Wrangler
```

### 2. Create the storage

```bash
npx wrangler d1 create lateral-p455-db        # prints a database_id — copy it
npx wrangler r2 bucket create lateral-p455-files
```

### 3. Configure `wrangler.toml`

Paste the D1 id you just got into `wrangler.toml`:

```toml
[[d1_databases]]
binding = "DB"
database_name = "lateral-p455-db"
database_id = "PASTE_YOUR_D1_DATABASE_ID_HERE"   # ← here
```

(You don't need to create any tables — the schema is created/migrated automatically on first write by
`ensure()` in `functions/api/messages.js`.)

### 4. Create the Pages project and deploy

```bash
npx wrangler pages project create lateral-p455 --production-branch main
npx wrangler pages deploy public --project-name=lateral-p455 --branch=main
```

Wrangler prints your URL, e.g. `https://lateral-p455.pages.dev`.

> **Bindings:** the `DB` and `FILES` bindings are declared in `wrangler.toml` and applied on deploy.
> If your Pages dashboard ever shows them missing, add them under
> **Pages → your project → Settings → Functions → Bindings** (`DB` → your D1, `FILES` → your R2).

### 5. Lock it down with a gate token

Generate a random token and set it as a Pages secret:

```bash
# generate one (pick either)
openssl rand -base64 24
node -e "console.log(require('crypto').randomBytes(24).toString('base64url'))"

# set it (you'll be prompted to paste the value)
npx wrangler pages secret put GATE_TOKEN --project-name=lateral-p455
```

Redeploy if you set the secret after deploying, then **unlock each device once**:

```
https://lateral-p455.pages.dev/?k=YOUR_TOKEN
```

That sets the cookie; from then on the device just works. Rotate anytime by setting a new
`GATE_TOKEN` and re‑opening the unlock link.

### 6. (Recommended) Custom domain + Cloudflare Access

1. **Pages → Custom domains:** add e.g. `pass.example.com` (Cloudflare manages DNS if the zone is on
   your account).
2. **Zero Trust → Access → Applications → Add → Self‑hosted:** set the domain to `pass.example.com`,
   choose an identity provider, and add a policy (e.g. *Allow → your email*).
3. **Tell the app about it:** set `ACCESS_HOST = "pass.example.com"` in `wrangler.toml` `[vars]` (or as
   a dashboard variable) and redeploy. Now that host trusts Access and the gate token is optional
   there.

### 7. Use it

Open the app on your phone and laptop, **set the same passphrase on each**, give each device a name,
and pass away. Add it to your home screen for an app‑like experience.

---

## Local development

```bash
echo "DEV_EMAIL=you@example.com" > .dev.vars   # stands in for the Access identity locally
npx wrangler pages dev public
```

`.dev.vars` is gitignored. With no `GATE_TOKEN` set, the gate is disabled for local dev. Open the
printed URL in two browser tabs (or two profiles), set the same passphrase, and pass text between
them. For real D1/R2 behavior locally, see the Wrangler docs on local bindings.

---

## Configuration reference

**Environment / secrets**

| Name | Where | Purpose |
| --- | --- | --- |
| `GATE_TOKEN` | Pages **secret** | The whole‑app lock (Layer 1). Unset = gate disabled. |
| `ACCESS_HOST` | `[vars]` / dashboard var | Host(s) fronted by Cloudflare Access; comma‑separated. The app trusts Access there. |
| `DEV_EMAIL` | `.dev.vars` (local only) | Stand‑in `owner` identity when there's no Access. |

**Bindings** (`wrangler.toml`)

| Binding | Type | Purpose |
| --- | --- | --- |
| `DB` | D1 | Encrypted text + encrypted file metadata |
| `FILES` | R2 | Encrypted file bytes |

**Tunable constants** (top of `public/app.js`)

| Constant | Default | Meaning |
| --- | --- | --- |
| `ITER` / `ITER_OLD` | 600000 / 150000 | PBKDF2 iterations (current / fallback for old items) |
| `MAX_CHARS` | 20000 | Max characters per text message |
| `MAX_FILE` | 25 MB | Max file size |
| `THUMB_MAX` | 6 MB | Auto‑render image thumbnails up to this size |
| `IDLE_MS` | 15 min | Auto‑lock timeout in "extra security" mode |

Server‑side, the per‑owner write limit lives in `functions/api/messages.js` (`RATE_PER_MIN`).

---

## Security notes & limitations

- **The passphrase is everything.** There is no recovery. If you forget it, your stored items are
  unreadable (by design). Choose something strong and identical across devices.
- **No forward secrecy.** All items under one passphrase share the same KDF inputs per session; if a
  passphrase is later compromised, previously captured ciphertext could be decrypted. This is a
  cross‑device clipboard, not a hardened messenger — for high‑threat communication use Signal.
- **The gate token is a bearer secret.** Anyone with the unlock link can reach the app (but still
  can't read content without the passphrase). Prefer Cloudflare Access for anything beyond personal
  use, and rotate the token if a link leaks.
- **Metadata the server can see:** item timestamps, sizes, your `owner` id, and that an item exists.
  It cannot see message text, filenames, or link previews.
- **The unfurl endpoint makes outbound requests** on your behalf (with SSRF guards). If you don't want
  that, remove `functions/api/unfurl.js` and the preview call in `app.js`.
- **No warranty.** Review the code and run your own deployment; don't trust a shared instance with
  anything sensitive.

Found a vulnerability? Please open an issue (or a private report) before disclosing publicly.

---

## Project structure

```
public/                     The PWA (static, no build)
  index.html                Lock screen + composer + message list
  app.js                    All client logic + Web Crypto (encrypt/decrypt)
  style.css                 Dark theme
  manifest.webmanifest      PWA manifest + Share Target
  sw.js                     Service worker (network‑first; never caches /api)
  icon*.png / icon.svg      App icons
functions/                  Cloudflare Pages Functions (serverless)
  _middleware.js            Security gate (GATE_TOKEN) / Cloudflare Access pass‑through
  api/_middleware.js        Resolves the per‑request `owner` identity
  api/messages.js           Text store, schema bootstrap, rate limit, expiry purge
  api/file.js               Encrypted file upload/download (R2)
  api/unfurl.js             Server‑side link‑preview fetcher (SSRF‑guarded)
wrangler.toml               Project name, bindings, ACCESS_HOST var
```

---

## License

[MIT](./LICENSE) — do whatever you want; no warranty.
