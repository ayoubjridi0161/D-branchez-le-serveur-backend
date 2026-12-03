import { createPrivateKey, createPublicKey } from 'node:crypto'
import { SignJWT, jwtVerify, exportJWK, generateKeyPair, calculateJwkThumbprint } from 'jose'

/**
 * ES256 (asymmetric) JWTs: the server signs with its private key, and ANY peer can
 * verify a token in the browser with the public key from /.well-known/jwks.json —
 * no secret is shared, and no call to the server is needed per message.
 */
export async function createTokenService({ privateKeyPem, issuer, audience, ttl }) {
  let privateKey, publicKey
  if (privateKeyPem) {
    privateKey = createPrivateKey(privateKeyPem)
    publicKey = createPublicKey(privateKey)
  } else {
    console.warn('[tokens] No JWT_PRIVATE_KEY: using a temporary key (tokens die on restart). Dev only.')
    ;({ privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true }))
  }
  const jwk = await exportJWK(publicKey)
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') throw new Error('JWT_PRIVATE_KEY must be an EC P-256 key (ES256)')
  const kid = await calculateJwkThumbprint(jwk)
  const publicJwk = { ...jwk, kid, alg: 'ES256', use: 'sig' }

  return {
    jwks: () => ({ keys: [publicJwk] }),

    /**
     * @param user {{id: string, username: string}}
     * @param sessionKey optional P-256 public JWK of a key pair the browser generated:
     *   it is bound into the token (`cnf.jwk`, RFC 7800) so peers can require that
     *   each P2P message is signed by that key — a copied token alone is useless.
     */
    async issue(user, sessionKey) {
      const jwt = new SignJWT({ username: user.username, ...(sessionKey && { cnf: { jwk: sessionKey } }) })
        .setProtectedHeader({ alg: 'ES256', kid, typ: 'JWT' })
        .setIssuer(issuer)
        .setAudience(audience)
        .setSubject(user.id)
        .setIssuedAt()
        .setExpirationTime(ttl)
      const token = await jwt.sign(privateKey)
      const { exp } = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString())
      return { token, expiresAt: exp * 1000 }
    },

    async verify(token) {
      const { payload } = await jwtVerify(token, publicKey, { issuer, audience, algorithms: ['ES256'] })
      return payload
    },
  }
}
