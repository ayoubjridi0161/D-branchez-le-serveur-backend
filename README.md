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
