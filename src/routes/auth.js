import { randomUUID } from 'node:crypto'
import { Router } from 'express'
import { hashPassword, verifyPassword, DUMMY_HASH } from '../password.js'

const USERNAME = /^[A-Za-z0-9_.-]{3,24}$/
const B64URL = /^[A-Za-z0-9_-]{43}$/ // a P-256 coordinate is 32 bytes

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status }
}

function readCredentials(body) {
  const { username, password } = body ?? {}
  if (typeof username !== 'string' || !USERNAME.test(username)) {
    throw new HttpError(400, 'username: 3–24 characters, letters, digits, . _ -')
  }
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
    throw new HttpError(400, 'password: 8–128 characters')
  }
  return { username, password }
}

/** Optional browser session key: a public P-256 JWK, nothing else accepted. */
function readSessionKey(body) {
  const k = body?.sessionKey
  if (k === undefined) return undefined
  if (!k || k.kty !== 'EC' || k.crv !== 'P-256' || !B64URL.test(k.x ?? '') || !B64URL.test(k.y ?? '') || 'd' in k) {
    throw new HttpError(400, 'sessionKey must be a public EC P-256 JWK {kty, crv, x, y}')
  }
  return { kty: 'EC', crv: 'P-256', x: k.x, y: k.y }
}

const publicUser = (u) => ({ id: u.id, username: u.username, createdAt: u.createdAt })

export function requireAuth(tokens) {
  return async (req, res, next) => {
    const m = /^Bearer (.+)$/.exec(req.get('authorization') ?? '')
    if (!m) return res.status(401).json({ error: 'Missing bearer token' })
    try {
      req.auth = await tokens.verify(m[1])
      next()
    } catch {
      res.status(401).json({ error: 'Invalid or expired token' })
    }
  }
}

export function authRouter({ db, tokens }) {
  const r = Router()

  r.post('/register', async (req, res) => {
    const { username, password } = readCredentials(req.body)
    const sessionKey = readSessionKey(req.body)
    const user = await db.createUser({ id: randomUUID(), username, passwordHash: await hashPassword(password) })
    if (!user) throw new HttpError(409, 'Username already taken')
    res.status(201).json({ user: publicUser(user), ...(await tokens.issue(user, sessionKey)) })
  })

  r.post('/login', async (req, res) => {
    const { username, password } = readCredentials(req.body)
    const sessionKey = readSessionKey(req.body)
    const user = await db.findByUsername(username)
    const ok = await verifyPassword(password, user?.passwordHash ?? DUMMY_HASH)
    if (!user || !ok) throw new HttpError(401, 'Invalid username or password')
    res.json({ user: publicUser(user), ...(await tokens.issue(user, sessionKey)) })
  })

  r.get('/me', requireAuth(tokens), async (req, res) => {
    const user = await db.findById(req.auth.sub)
    if (!user) throw new HttpError(404, 'User no longer exists')
    res.json({ user: publicUser(user), token: { exp: req.auth.exp * 1000, sessionKey: req.auth.cnf?.jwk ?? null } })
  })

  return r
}
