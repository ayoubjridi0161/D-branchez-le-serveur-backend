# Auth API (Express)

The **only** server in the project. It creates accounts, signs identity tokens, and orders leaderboard versions.
Articles and votes never go through it: they stay peer-to-peer (Yjs + Trystero). Scores are still shared
peer-to-peer, but the server decides which version of each leaderboard is the latest (see below).

- Express 5 · `@libsql/client` (SQLite file locally, **Turso** in production — same code) · `jose` (ES256 JWT) · Node built-in `scrypt` for passwords
- No native modules to compile; 5 runtime dependencies.

## Run

```bash
cd server
cp .env.example .env
npm install
npm run dev            # http://localhost:8787  (watch mode, SQLite in ./data/)
npm test               # 9 tests (node:test, in-memory DB)
```

Docker (from the repo root): `docker compose up --build` → API on :8787, SQLite kept in the `api-data` volume.
`docker compose --profile web up --build` also starts the Vite frontend on :5173. Stop with `docker compose down`
(`down -v` also deletes the database).

## Endpoints

| Method | Path | Body / header | Response |
|---|---|---|---|
| GET | `/health` | — | `{ok:true}` (checks the DB) |
| GET | `/.well-known/jwks.json` | — | public key(s) used to verify tokens |
| POST | `/api/auth/register` | `{username, password, sessionKey?}` | `201 {user, token, expiresAt}` · `409` taken |
| POST | `/api/auth/login` | `{username, password, sessionKey?}` | `200 {user, token, expiresAt}` · `401` |
| GET | `/api/auth/me` | `Authorization: Bearer <token>` | `{user, token:{exp, sessionKey}}` |
| GET | `/api/scores/:gameId?known=N` | — | `{version, entries}` (`entries` is `null` if `N` is already the latest) |
| POST | `/api/scores/:gameId/commit` | `Authorization: Bearer <token>`, `{baseVersion, entry}` | `200 {version}` · `409 {error, version}` if not on the latest version · `400` invalid or not a new best |

### Leaderboard versions

Before saving a score, a client fetches the latest version and its entries, then commits with
`baseVersion` = that version. If someone committed in between, the server answers `409` and the client syncs
and retries. Each accepted score increments the version. The server checks that `entry` is the caller's own,
signed with the session key in their token (same signature format as `src/verify.ts` in the frontend), with a
higher `counter` and a better `value` than their stored best. Commits for one game run one at a time
(in-process lock: run a single server instance).

Rules: username 3–24 chars `[A-Za-z0-9_.-]`, unique case-insensitively; password 8–128 chars.
Login and register are rate-limited (20 attempts / 15 min / IP). Body limit 4 KB. CORS restricted to `CORS_ORIGINS`.

## Why ES256 + JWKS (and not a shared secret)

The P2P limitation we fix (see `p2p-limitations` §2.3): on a public relay anyone can join a room and write
"author: Alice". With **asymmetric** tokens, the server signs with its private key and **every browser
verifies with the public key** — offline, without calling the server for each message.

`sessionKey` closes the remaining hole: a token copied from the shared Yjs doc could be replayed by someone
else. So at login the browser generates its own key pair and sends the **public** half; the server puts it in
the token (`cnf.jwk`). Each P2P entry is then signed with the browser's private key, and peers accept it only if
that signature matches the key inside a valid token.

## Frontend integration (for the frontend team)

```ts
// 1. Login: create a session key pair, keep the private key in memory/IndexedDB (not extractable)
const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', keys.publicKey)
const res = await fetch(`${import.meta.env.VITE_API_URL}/api/auth/login`, {
  method: 'POST', headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ username, password, sessionKey: { kty, crv, x, y } }),
})
const { token } = await res.json()

// 2. Writing a guestbook entry: attach the token + a signature of the content
const content = JSON.stringify({ id, text, ts })
const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, new TextEncoder().encode(content))
entries.push([{ content, token, sig: btoa(String.fromCharCode(...new Uint8Array(sig))) }])

// 3. Displaying entries from peers: verify, and take the author from the token, never from the entry
import { createRemoteJWKSet, jwtVerify, importJWK } from 'jose'
const JWKS = createRemoteJWKSet(new URL(`${import.meta.env.VITE_API_URL}/.well-known/jwks.json`)) // cached
async function verifyEntry(e) {
  const { payload } = await jwtVerify(e.token, JWKS, { issuer: 'museum-p2p-auth', audience: 'museum-p2p' })
  const key = await importJWK({ ...payload.cnf.jwk, alg: 'ES256' }, 'ES256')
  const sig = Uint8Array.from(atob(e.sig), (c) => c.charCodeAt(0))
  const ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, new TextEncoder().encode(e.content))
  if (!ok) throw new Error('bad signature')
  return { ...JSON.parse(e.content), author: payload.username } // verified author
}
```

Unverified entries should be hidden (or shown as "unverified"). Note `jwtVerify` checks expiry: if old entries
must stay visible after the token expires, verify with `{ currentDate: new Date(entryTs) }` instead.

## Deploy for free

1. **Database — Turso** (free plan, no credit card): create a DB, then set
   `DATABASE_URL=libsql://<db>-<org>.turso.io` and `DATABASE_AUTH_TOKEN=<token>`.
   Needed because free web hosts wipe their disk on restart, which would delete a local SQLite file.
2. **API — any Docker host or Node host.** `render.yaml` (repo root) is a ready Blueprint for Render's free
   instance (it sleeps when idle: first request after a pause is slow — open `/health` before the demo).
   Set `JWT_PRIVATE_KEY` (`npm run keygen`), `CORS_ORIGINS` (your frontend URL), the two DB variables.
   The app reads `PORT`, binds `0.0.0.0`, needs no volume and no Compose.
3. **Frontend** stays static (Cloudflare Pages / GitHub Pages / Netlify) with `VITE_API_URL` set to the API URL.

If the API is down or asleep, P2P still works — only new logins are blocked, and already-issued tokens keep
verifying in browsers (the JWKS is cached).

## Environment variables

| Variable | Default | Notes |
|---|---|---|
| `PORT` / `HOST` | `8787` / `0.0.0.0` | hosts set `PORT` themselves |
| `DATABASE_URL` | `file:./data/museum.db` | `libsql://…` for Turso |
| `DATABASE_AUTH_TOKEN` | — | Turso only |
| `JWT_PRIVATE_KEY` | temp key in dev | **required** in production; one line with `\n` |
| `JWT_TTL` | `12h` | |
| `CORS_ORIGINS` | `http://localhost:5173,…` | comma-separated |
| `AUTH_RATE_LIMIT` | `20` | per IP / 15 min |
| `TRUST_PROXY` | `1` in prod | hop count for correct client IPs behind a proxy |
