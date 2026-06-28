# Security Policy

## Reporting a vulnerability

Please report security issues **privately first**. Open a
[GitHub Security Advisory](../../security/advisories/new) (preferred) or contact the maintainer
directly — do not open a public issue for an unfixed vulnerability. Please allow reasonable time
for a fix before any public disclosure. Thank you for helping keep users safe.

## What Lateral-P455 protects

- **Message text, file contents, and file names** are end-to-end encrypted in the browser
  (`AES-256-GCM`, key derived from your passphrase via `PBKDF2`, 600k iterations). The server stores
  only `{salt, iv, ciphertext}`.
- The **passphrase and derived key never leave your device.** A server compromise exposes ciphertext
  only.

## Known limitations (by design)

- **No forward secrecy.** Items under one passphrase share key-derivation inputs; if a passphrase is
  later compromised, previously captured ciphertext could be decrypted. This is a cross-device
  clipboard, not a hardened messenger — for high-threat use, use a dedicated secure messenger.
- **Metadata visible to the server:** item timestamps, sizes, your `owner` id, and that an item
  exists. Never the plaintext, filenames, or link previews.
- **The gate token is a bearer secret.** Anyone with the unlock link can reach the app (but still
  cannot read content without the passphrase). Prefer Cloudflare Access for real authentication.
- **The link-preview endpoint** makes outbound requests on your behalf (SSRF-guarded: HTTP(S) only,
  private/loopback ranges blocked, timeout + size caps). Remove `functions/api/unfurl.js` to disable.

## Hardening checklist for operators

- Put the app behind **Cloudflare Access** for per-identity isolation.
- Use a long, random `GATE_TOKEN`; rotate it if an unlock link ever leaks.
- Keep **retention short** (delete-after-read or short TTLs) for sensitive content.
- Choose a **strong, unique passphrase** — there is no recovery if it's lost.
