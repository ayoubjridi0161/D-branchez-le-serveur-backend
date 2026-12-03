import { loadConfig } from './config.js'
import { openDb } from './db.js'
import { createTokenService } from './tokens.js'
import { createApp } from './app.js'

const config = loadConfig()
const db = await openDb({ url: config.databaseUrl, authToken: config.databaseAuthToken })
const tokens = await createTokenService({
  privateKeyPem: config.jwtPrivateKey, issuer: config.jwtIssuer, audience: config.jwtAudience, ttl: config.jwtTtl,
})
const server = createApp({ db, tokens, config }).listen(config.port, config.host, () => {
  console.log(`[auth] listening on http://${config.host}:${config.port} · db ${config.databaseUrl.split('?')[0].replace(/\/\/.*@/, '//***@')}`)
})

const stop = () => server.close(() => { db.close(); process.exit(0) })
process.on('SIGTERM', stop)
process.on('SIGINT', stop)
