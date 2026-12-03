import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { createLocalJWKSet, jwtVerify, generateKeyPair, exportJWK } from 'jose'
import { loadConfig } from '../src/config.js'
import { openDb } from '../src/db.js'
import { createTokenService } from '../src/tokens.js'
import { createApp } from '../src/app.js'

let server, base, db
const config = loadConfig({ DATABASE_URL: ':memory:', AUTH_RATE_LIMIT: '1000' })

before(async () => {
  db = await openDb({ url: config.databaseUrl })
  const tokens = await createTokenService({ issuer: config.jwtIssuer, audience: config.jwtAudience, ttl: '1h' })
  server = createApp({ db, tokens, config }).listen(0)
  await new Promise((r) => server.once('listening', r))
  base = `http://127.0.0.1:${server.address().port}`
})
after(() => { server.close(); db.close() })

const post = (path, body, headers = {}) =>
  fetch(base + path, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) })

test('health is ok', async () => {
  const r = await fetch(`${base}/health`)
  assert.equal(r.status, 200)
  assert.deepEqual(await r.json(), { ok: true })
})

test('register returns a token that a peer verifies with the public JWKS only', async () => {
  const r = await post('/api/auth/register', { username: 'alice', password: 'correct horse' })
  assert.equal(r.status, 201)
  const { token, user, expiresAt } = await r.json()
  assert.equal(user.username, 'alice')
  assert.ok(expiresAt > Date.now())

  // What another browser does: fetch the JWKS once, then verify locally.
  const jwks = await (await fetch(`${base}/.well-known/jwks.json`)).json()
  assert.equal(jwks.keys[0].d, undefined, 'private part must never be published')
  const { payload } = await jwtVerify(token, createLocalJWKSet(jwks), { issuer: config.jwtIssuer, audience: config.jwtAudience })
  assert.equal(payload.username, 'alice')
  assert.equal(payload.sub, user.id)
})

test('usernames are unique, case-insensitively', async () => {
  await post('/api/auth/register', { username: 'bob', password: 'password1' })
  const r = await post('/api/auth/register', { username: 'BOB', password: 'password2' })
  assert.equal(r.status, 409)
})

test('rejects invalid input', async () => {
  for (const body of [{}, { username: 'a', password: 'longenough' }, { username: 'ok_name', password: 'short' },
    { username: 'bad name!', password: 'longenough' }, { username: ['x'], password: 'longenough' }]) {
    assert.equal((await post('/api/auth/register', body)).status, 400, JSON.stringify(body))
  }
  const r = await fetch(`${base}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{oops' })
  assert.equal(r.status, 400)
})

test('login: wrong password and unknown user give the same 401', async () => {
  await post('/api/auth/register', { username: 'carol', password: 'secret-pass' })
  const wrong = await post('/api/auth/login', { username: 'carol', password: 'nope-nope' })
  const unknown = await post('/api/auth/login', { username: 'nobody', password: 'nope-nope' })
  assert.equal(wrong.status, 401)
  assert.equal(unknown.status, 401)
  assert.deepEqual(await wrong.json(), await unknown.json())
  const ok = await post('/api/auth/login', { username: 'Carol', password: 'secret-pass' })
  assert.equal(ok.status, 200)
  assert.equal((await ok.json()).user.username, 'carol')
})

test('/me needs a valid token; tampered tokens are refused', async () => {
  const { token } = await (await post('/api/auth/register', { username: 'dave', password: 'password123' })).json()
  assert.equal((await fetch(`${base}/api/auth/me`)).status, 401)
  const me = await fetch(`${base}/api/auth/me`, { headers: { authorization: `Bearer ${token}` } })
  assert.equal(me.status, 200)
  assert.equal((await me.json()).user.username, 'dave')

  const [h, p, s] = token.split('.')
  const forged = JSON.parse(Buffer.from(p, 'base64url'))
  forged.username = 'admin'
  const bad = `${h}.${Buffer.from(JSON.stringify(forged)).toString('base64url')}.${s}`
  assert.equal((await fetch(`${base}/api/auth/me`, { headers: { authorization: `Bearer ${bad}` } })).status, 401)
})

test('binds a browser session key into the token (cnf.jwk); rejects private or malformed keys', async () => {
  const { publicKey, privateKey } = await generateKeyPair('ES256', { extractable: true })
  const pub = await exportJWK(publicKey)
  const r = await post('/api/auth/register', { username: 'erin', password: 'password123', sessionKey: pub })
  assert.equal(r.status, 201)
  const { token } = await r.json()
  const me = await (await fetch(`${base}/api/auth/me`, { headers: { authorization: `Bearer ${token}` } })).json()
  assert.deepEqual(me.token.sessionKey, { kty: 'EC', crv: 'P-256', x: pub.x, y: pub.y })

  const priv = await exportJWK(privateKey)
  assert.equal((await post('/api/auth/login', { username: 'erin', password: 'password123', sessionKey: priv })).status, 400)
  assert.equal((await post('/api/auth/login', { username: 'erin', password: 'password123', sessionKey: { kty: 'RSA' } })).status, 400)
})

test('rate limits login attempts per IP', async () => {
  const strict = loadConfig({ DATABASE_URL: ':memory:', AUTH_RATE_LIMIT: '3' })
  const db2 = await openDb({ url: ':memory:' })
  const tokens = await createTokenService({ issuer: 'i', audience: 'a', ttl: '1h' })
  const s = createApp({ db: db2, tokens, config: strict }).listen(0)
  await new Promise((r) => s.once('listening', r))
  const url = `http://127.0.0.1:${s.address().port}/api/auth/login`
  const codes = []
  for (let i = 0; i < 4; i++) {
    codes.push((await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'x_user', password: 'whatever1' }) })).status)
  }
  s.close(); db2.close()
  assert.deepEqual(codes, [401, 401, 401, 429])
})

test('a local SQLite file persists users across restarts', async () => {
  const { mkdtemp, rm } = await import('node:fs/promises')
  const { tmpdir } = await import('node:os')
  const dir = await mkdtemp(`${tmpdir()}/museum-`)
  const url = `file:${dir}/sub/museum.db`
  const a = await openDb({ url })
  await a.createUser({ id: 'u1', username: 'frank', passwordHash: 'h' })
  a.close()
  const b = await openDb({ url })
  assert.equal((await b.findByUsername('FRANK')).id, 'u1')
  b.close()
  await rm(dir, { recursive: true, maxRetries: 10 }) // Windows releases the file lock a moment after close()
})
