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
    async ping() {
      await client.execute('SELECT 1')
    },
    close: () => client.close(),
  }
}
