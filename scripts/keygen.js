// Prints a fresh ES256 private key as a one-line env value for JWT_PRIVATE_KEY.
import { generateKeyPairSync } from 'node:crypto'
const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
const pem = privateKey.export({ type: 'pkcs8', format: 'pem' })
console.log(`JWT_PRIVATE_KEY="${pem.trim().replace(/\n/g, '\\n')}"`)
