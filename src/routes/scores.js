import { webcrypto } from 'node:crypto'
import { Router } from 'express'
import { requireAuth } from './auth.js'

const GAME_ID = /^[A-Za-z0-9_-]{1,40}$/
const CLOCK_SKEW_MS = 5 * 60_000

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status }
}

function readGameId(req) {
  const { gameId } = req.params
  if (!GAME_ID.test(gameId)) throw new HttpError(400, 'gameId: 1–40 characters, letters, digits, _ -')
  return gameId
}

// The browser signs JSON.stringify([scope, userId, value, counter, ts]) with its session key
// (museum-p2p/src/verify.ts). Keep the two in step.
async function signatureOk(entry, scope, jwk) {
  try {
    const key = await webcrypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    const data = new TextEncoder().encode(JSON.stringify([scope, entry.userId, entry.value, entry.counter, entry.ts]))
    return await webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, Buffer.from(entry.sig, 'base64'), data)
  } catch {
    return false
  }
}

/**
 * Version manager for leaderboards. Peers still share scores peer-to-peer, but the server
 * decides the order: a score is accepted only on top of the latest version, and each
 * accepted score increments the version.
 *
 *   GET  /api/scores/:gameId?known=N   -> { version, entries }   (entries null if N is already the latest)
 *   POST /api/scores/:gameId/commit    { baseVersion, entry } -> { version }
 *                                       409 { error, version } if baseVersion is not the latest
 */
export function scoresRouter({ db, tokens }) {
  const r = Router()

  // One commit at a time per game, so two players cannot both pass the version check.
  // ponytail: in-process lock, fine for one server instance; use a database compare-and-set if you run several.
  const locks = new Map()
  const withLock = (gameId, fn) => {
    const run = (locks.get(gameId) ?? Promise.resolve()).catch(() => {}).then(fn)
    locks.set(gameId, run)
    return run
  }

  r.get('/:gameId', async (req, res) => {
    const gameId = readGameId(req)
    const version = await db.scoreVersion(gameId)
    const upToDate = req.query.known !== undefined && Number(req.query.known) === version
    res.json({ version, entries: upToDate ? null : await db.listScores(gameId) })
  })

  r.post('/:gameId/commit', requireAuth(tokens), async (req, res) => {
    const gameId = readGameId(req)
    const { baseVersion, entry: e } = req.body ?? {}
    if (!Number.isSafeInteger(baseVersion) || baseVersion < 0) throw new HttpError(400, 'baseVersion must be the version you synced')
    if (!e || typeof e !== 'object') throw new HttpError(400, 'entry is required')

    // The entry must be this user's, signed by the key in their login token, and recent.
    const bearer = /^Bearer (.+)$/.exec(req.get('authorization'))[1]
    if (e.userId !== req.auth.sub || e.token !== bearer) throw new HttpError(403, 'You can only submit your own score, signed with your current login')
    if (!Number.isFinite(e.value) || !Number.isSafeInteger(e.counter) || e.counter < 1 || !Number.isFinite(e.ts) || typeof e.sig !== 'string') {
      throw new HttpError(400, 'entry: {userId, value, counter, ts, sig, token}')
    }
    if (Math.abs(e.ts - Date.now()) > CLOCK_SKEW_MS) throw new HttpError(400, 'entry.ts is too far from the server time')
    if (!req.auth.cnf?.jwk) throw new HttpError(401, 'Log in again: this token has no session key')
    if (!(await signatureOk(e, `leaderboard:${gameId}`, req.auth.cnf.jwk))) throw new HttpError(400, 'Invalid signature')

    const entry = { userId: e.userId, value: e.value, counter: e.counter, ts: e.ts, sig: e.sig, token: e.token }
    const result = await withLock(gameId, async () => {
      const version = await db.scoreVersion(gameId)
      if (baseVersion !== version) return { status: 409, body: { error: 'A newer version exists: sync, then retry', version } }
      const current = await db.findScore(gameId, entry.userId)
      if (current && entry.counter <= current.counter) return { status: 409, body: { error: 'Outdated entry: sync, then retry', version } }
      if (current && entry.value <= current.value) return { status: 400, body: { error: 'Not better than your best score', version } }
      await db.saveScore(gameId, entry, version + 1)
      return { status: 200, body: { version: version + 1 } }
    })
    res.status(result.status).json(result.body)
  })

  return r
}
