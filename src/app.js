import express from 'express'
import cors from 'cors'
import { rateLimit } from 'express-rate-limit'
import { authRouter } from './routes/auth.js'
import { scoresRouter } from './routes/scores.js'

export function createApp({ db, tokens, config }) {
  const app = express()
  app.disable('x-powered-by')
  app.set('trust proxy', /^\d+$/.test(config.trustProxy) ? Number(config.trustProxy) : config.trustProxy === 'true')

  app.use(cors({ origin: config.corsOrigins, methods: ['GET', 'POST'], allowedHeaders: ['Content-Type', 'Authorization'] }))
  app.use(express.json({ limit: '4kb' }))

  app.get('/health', async (_req, res) => {
    try {
      await db.ping()
      res.json({ ok: true })
    } catch {
      res.status(503).json({ ok: false })
    }
  })

  // Public key(s) for peers to verify tokens locally. Cache-friendly: rarely changes.
  app.get('/.well-known/jwks.json', (_req, res) => {
    res.set('Cache-Control', 'public, max-age=3600').json(tokens.jwks())
  })

  const limiter = rateLimit({ windowMs: 15 * 60_000, limit: config.authRateLimit, standardHeaders: 'draft-8', legacyHeaders: false,
    message: { error: 'Too many attempts, try again later' } })
  app.use('/api/auth/login', limiter)
  app.use('/api/auth/register', limiter)
  app.use('/api/auth', authRouter({ db, tokens }))
  app.use('/api/scores', scoresRouter({ db, tokens }))

  app.use((_req, res) => res.status(404).json({ error: 'Not found' }))
  // eslint-disable-next-line no-unused-vars
  app.use((err, _req, res, _next) => {
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Invalid JSON' })
    if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Body too large' })
    if (err.status && err.status < 500) return res.status(err.status).json({ error: err.message })
    console.error(err)
    res.status(500).json({ error: 'Internal error' })
  })
  return app
}
