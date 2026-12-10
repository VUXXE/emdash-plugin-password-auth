# emdash-plugin-password-auth

Two-stage PBKDF2-HMAC-SHA256 email & password authentication for **EmDash CMS**, designed to run comfortably inside **Cloudflare Workers Free** (10 ms CPU limit per request).

## Architecture

1. **Client & CLI (`100,000` PBKDF2 iterations):** Before sending credentials over HTTPS, the browser/CLI stretches the raw password with an email-bound domain-separated salt (`"emdash-auth:" + normalizedEmail`).
2. **Cloudflare Worker (`5,000` PBKDF2 iterations):** The Worker validates the stretched secret and hashes/verifies it with a fresh 16-byte random per-user salt, keeping Worker CPU time to ~1–3 ms while maintaining `105,000` total PBKDF2 iterations against offline D1 database leaks.
3. **Brute-force protection:** 5 failed login attempts within 15 minutes locks that email for 15 minutes (`HTTP 429` + `Retry-After`), stored in EmDash's shared `_plugin_storage` table (no extra D1 migration required).

> Note: Because the client-side salt is derived from the normalized email address, changing a user's email requires resetting their password.

## Installation

```bash
npm install github:VUXXE/emdash-plugin-password-auth
```

```js
// astro.config.mjs
import { defineConfig } from 'astro/config';
import emdash from 'emdash/astro';
import { passwordAuth, passwordAuthPlugin } from 'emdash-plugin-password-auth';

export default defineConfig({
  integrations: [
    emdash({
      // ...
      authProviders: [passwordAuth()],
      plugins: [passwordAuthPlugin()],
    }),
  ],
});
```

## CLI Usage (Remote Cloudflare D1)

Set or revoke a password for an existing account without sending plaintext passwords over D1 query logs:

```bash
npx emdash-password-set --email admin@example.com --db-name your-d1-db --remote
```
