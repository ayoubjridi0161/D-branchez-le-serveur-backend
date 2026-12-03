const list = (v) => (v ?? '').split(',').map((s) => s.trim()).filter(Boolean)

/** All configuration comes from environment variables (see .env.example). */
export function loadConfig(env = process.env) {
  const production = env.NODE_ENV === 'production'
  const config = {
    production,
    port: Number(env.PORT ?? 8787),
    host: env.HOST ?? '0.0.0.0',
    // file:… = local SQLite file · libsql://… = Turso (free, no card) · :memory: = tests
    databaseUrl: env.DATABASE_URL ?? 'file:./data/museum.db',
    databaseAuthToken: env.DATABASE_AUTH_TOKEN || undefined,
    // ES256 private key, PKCS#8 PEM (`npm run keygen`). "\n" escapes are accepted.
    jwtPrivateKey: env.JWT_PRIVATE_KEY ? env.JWT_PRIVATE_KEY.replace(/\\n/g, '\n') : undefined,
    jwtIssuer: env.JWT_ISSUER ?? 'museum-p2p-auth',
    jwtAudience: env.JWT_AUDIENCE ?? 'museum-p2p',
    jwtTtl: env.JWT_TTL ?? '12h',
    corsOrigins: list(env.CORS_ORIGINS ?? 'http://localhost:5173,http://127.0.0.1:5173'),
    authRateLimit: Number(env.AUTH_RATE_LIMIT ?? 20), // attempts per IP per 15 min
    trustProxy: env.TRUST_PROXY ?? (production ? '1' : 'false'),
  }
  if (production && !config.jwtPrivateKey) {
    throw new Error('JWT_PRIVATE_KEY is required in production (run `npm run keygen`).')
  }
  if (production && config.databaseUrl.startsWith('file:')) {
    console.warn('[config] DATABASE_URL is a local file: on most free hosts the disk is wiped on restart. Use Turso (libsql://…).')
  }
  return config
}
