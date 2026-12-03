import { mkdir } from 'node:fs/promises'
import { dirname } from 'node:path'
import { createClient } from '@libsql/client'

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at    INTEGER NOT NULL
  )`,
  // Leaderboards: the server decides which version is the latest. One row per game.
  `CREATE TABLE IF NOT EXISTS score_versions (
    game_id TEXT PRIMARY KEY,
    version INTEGER NOT NULL
  )`,
  // Each player's current best, as the signed entry peers also share (JSON).
  `CREATE TABLE IF NOT EXISTS scores (
    game_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    entry   TEXT NOT NULL,
    PRIMARY KEY (game_id, user_id)
  )`,
]

const toUser = (row) =>
  row && { id: row.id, username: row.username, passwordHash: row.password_hash, createdAt: Number(row.created_at) }

/** Same code for a local SQLite file and a remote Turso database. */
export async function openDb({ url, authToken }) {
  if (url.startsWith('file:') && !url.includes(':memory:')) {
    await mkdir(dirname(url.slice('file:'.length)), { recursive: true })
  }
  const client = createClient({ url, authToken })
  for (const sql of SCHEMA) await client.execute(sql)

  return {
    /** Returns the user, or null if the username is taken. */
    async createUser({ id, username, passwordHash }) {
      try {
        await client.execute({
          sql: 'INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?)',
          args: [id, username, passwordHash, Date.now()],
        })
      } catch (err) {
        if (/UNIQUE constraint failed/i.test(String(err?.message ?? err))) return null
        throw err
      }
      return this.findById(id)
    },
    async findByUsername(username) {
      const r = await client.execute({ sql: 'SELECT * FROM users WHERE username = ?', args: [username] })
      return toUser(r.rows[0])
    },
    async findById(id) {
      const r = await client.execute({ sql: 'SELECT * FROM users WHERE id = ?', args: [id] })
      return toUser(r.rows[0])
    },
    async scoreVersion(gameId) {
      const r = await client.execute({ sql: 'SELECT version FROM score_versions WHERE game_id = ?', args: [gameId] })
      return Number(r.rows[0]?.version ?? 0)
    },
    async listScores(gameId) {
      const r = await client.execute({ sql: 'SELECT entry FROM scores WHERE game_id = ?', args: [gameId] })
      return r.rows.map((row) => JSON.parse(row.entry))
    },
    async findScore(gameId, userId) {
      const r = await client.execute({ sql: 'SELECT entry FROM scores WHERE game_id = ? AND user_id = ?', args: [gameId, userId] })
      return r.rows[0] ? JSON.parse(r.rows[0].entry) : null
    },
    /** Saves the entry and the new version together: both or neither. */
    async saveScore(gameId, entry, version) {
      await client.batch(
        [
          {
            sql: `INSERT INTO scores (game_id, user_id, entry) VALUES (?, ?, ?)
                  ON CONFLICT (game_id, user_id) DO UPDATE SET entry = excluded.entry`,
            args: [gameId, entry.userId, JSON.stringify(entry)],
          },
          {
            sql: `INSERT INTO score_versions (game_id, version) VALUES (?, ?)
                  ON CONFLICT (game_id) DO UPDATE SET version = excluded.version`,
            args: [gameId, version],
          },
        ],
        'write',
      )
    },
    async ping() {
      await client.execute('SELECT 1')
    },
    close: () => client.close(),
  }
}
