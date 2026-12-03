import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { webcrypto } from 'node:crypto'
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

const post = (path, body, token) =>
  fetch(base + path, { method: 'POST', headers: { 'content-type': 'application/json', ...(token && { authorization: `Bearer ${token}` }) }, body: JSON.stringify(body) })

// What the browser does (src/auth.ts + src/verify.ts): a session key pair, its public half in the token.
async function player(username) {
  const keys = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
  const { x, y } = await webcrypto.subtle.exportKey('jwk', keys.publicKey)
  const r = await post('/api/auth/register', { username, password: 'password123', sessionKey: { kty: 'EC', crv: 'P-256', x, y } })
  const { user, token } = await r.json()
  const sign = async (value, counter, game = 'demo', ts = Date.now()) => {
    const data = new TextEncoder().encode(JSON.stringify([`leaderboard:${game}`, user.id, value, counter, ts]))
    const sig = Buffer.from(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, data)).toString('base64')
    return { userId: user.id, value, counter, ts, sig, token }
  }
  return { user, token, sign }
}

const commit = (p, baseVersion, entry, game = 'demo') => post(`/api/scores/${game}/commit`, { baseVersion, entry }, p.token)

test('a score is accepted on the latest version and increments it', async () => {
  const alice = await player('alice')
  assert.deepEqual(await (await fetch(`${base}/api/scores/v1`)).json(), { version: 0, entries: [] })

  const r = await commit(alice, 0, await alice.sign(10, 1, 'v1'), 'v1')
  assert.equal(r.status, 200)
  assert.deepEqual(await r.json(), { version: 1 })

  const latest = await (await fetch(`${base}/api/scores/v1`)).json()
  assert.equal(latest.version, 1)
  assert.equal(latest.entries[0].value, 10)
  assert.deepEqual(await (await fetch(`${base}/api/scores/v1?known=1`)).json(), { version: 1, entries: null }, 'up to date: no entries sent')
})

test('a peer that is behind gets 409 with the latest version, then succeeds after syncing', async () => {
  const bob = await player('bob_'), carol = await player('carol')
  assert.equal((await commit(bob, 0, await bob.sign(5, 1, 'v2'), 'v2')).status, 200) // version 1
  const stale = await commit(carol, 0, await carol.sign(7, 1, 'v2'), 'v2') // carol still thinks version is 0
  assert.equal(stale.status, 409)
  const { version } = await stale.json()
  assert.equal(version, 1)
  assert.equal((await commit(carol, version, await carol.sign(7, 1, 'v2'), 'v2')).status, 200)
  assert.equal((await (await fetch(`${base}/api/scores/v2`)).json()).version, 2)
})

test('two players committing on the same version: exactly one wins', async () => {
  const d = await player('dave'), e = await player('erin')
  const results = await Promise.all([commit(d, 0, await d.sign(1, 1, 'race'), 'race'), commit(e, 0, await e.sign(2, 1, 'race'), 'race')])
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 409])
})

test('rejects stale counters, lower scores, forged and foreign entries', async () => {
  const f = await player('frank'), g = await player('grace')
  assert.equal((await commit(f, 0, await f.sign(50, 2, 'rules'), 'rules')).status, 200)
  assert.equal((await commit(f, 1, await f.sign(60, 2, 'rules'), 'rules')).status, 409, 'counter must go up')
  assert.equal((await commit(f, 1, await f.sign(40, 3, 'rules'), 'rules')).status, 400, 'not a new best')
  const forged = { ...(await f.sign(99, 3, 'rules')), value: 999 }
  assert.equal((await commit(f, 1, forged, 'rules')).status, 400, 'signature must match')
  assert.equal((await commit(g, 1, await f.sign(99, 3, 'rules'), 'rules')).status, 403, "cannot submit someone else's entry")
  assert.equal((await post('/api/scores/rules/commit', { baseVersion: 1, entry: await f.sign(99, 3, 'rules') })).status, 401, 'login required')
  assert.equal((await commit(f, 1, await f.sign(99, 3, 'rules', Date.now() - 3600_000), 'rules')).status, 400, 'old timestamp')
  assert.equal((await fetch(`${base}/api/scores/bad%20id`)).status, 400)
  assert.equal((await (await fetch(`${base}/api/scores/rules`)).json()).version, 1, 'nothing rejected changed the version')
})
