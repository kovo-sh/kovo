// How the lab's Supabase (`lab-supabase.mjs`) signs the tokens of signed-in users, as a hosted project does
// (https://supabase.com/docs/guides/auth/signing-keys, read on 2026-12-29):
//
//   key_pair        a new project: Auth signs with a private key (ES256) and publishes the public one at
//                   `/auth/v1/.well-known/jwks.json`. The legacy JWT secret stays trusted, because the anon and service_role keys
//                   are signed with it, and so are the tokens of users who signed in before the change of keys
//   legacy_secret   a project from before signing keys: the one shared secret signs everything, and the published list is empty
//
// What each server reads, from its source at the pinned tag:
//
//   Auth       `GOTRUE_JWT_KEYS` (`internal/conf/jwk.go`): a list of JWKs, of which one may `sign`. It publishes the public part of each,
//              and no `oct` key (`internal/api/jwks.go`). Its algorithms are those of the list, so the shared secret has to be in it
//   PostgREST  `PGRST_JWT_SECRET` (`Config.hs`, `parseSecret`): a secret or a JWK set
//   Storage    `JWT_JWKS` (`src/internal/auth/jwt.ts`): a JWK set, beside the secret in `AUTH_JWT_SECRET`, which goes on signing its URLs
import { createECDH, createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto'

/**
 * @typedef {'key_pair' | 'legacy_secret'} SupabaseSigning
 * @typedef {{ kid: string, x: string, y: string, d: string }} SigningKeyPair a P-256 key as a JWK has it; `d` is the private part
 */

/** One part of a JSON Web Token. @param {unknown} value */
export const jwtPart = value => Buffer.from(JSON.stringify(value)).toString('base64url')

/** What a private key's `d` says of the rest, null when it is no P-256 private key. @param {string} d @returns {SigningKeyPair | null} */
export function signingKeyPair(d) {
  if (!/^[A-Za-z0-9_-]{43}$/.test(d)) return null
  const ecdh = createECDH('prime256v1')
  try {
    ecdh.setPrivateKey(Buffer.from(d, 'base64url'))
  } catch {
    // Zero, or a number outside the curve's order.
    return null
  }
  // Uncompressed: one byte 04, then the two coordinates of 32 bytes.
  const point = ecdh.getPublicKey()
  const [x, y] = [point.subarray(1, 33), point.subarray(33)].map(part => part.toString('base64url'))
  // The key's own fingerprint (RFC 7638): the same key always has the same id, and another key another one.
  const kid = createHash('sha256').update(JSON.stringify({ crv: 'P-256', kty: 'EC', x, y })).digest('base64url')
  return { kid, x, y, d }
}

/** @returns {SigningKeyPair} */
export function newSigningKeyPair() {
  const { d } = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' })
  return /** @type {SigningKeyPair} */ (signingKeyPair(/** @type {string} */ (d)))
}

const publicJwk = ({ kid, x, y }) => ({ kty: 'EC', crv: 'P-256', alg: 'ES256', use: 'sig', kid, x, y })

/** The public key as the text file most programs keep it in (PEM). @param {SigningKeyPair} pair */
export const publicKeyPem = pair =>
  String(createPublicKey({ key: publicJwk(pair), format: 'jwk' }).export({ type: 'spki', format: 'pem' }))

/** An ES256 JSON Web Token that names its key. @param {SigningKeyPair} pair @param {Record<string, unknown>} claims */
export function signJwtWithPair(pair, claims) {
  const data = `${jwtPart({ alg: 'ES256', typ: 'JWT', kid: pair.kid })}.${jwtPart(claims)}`
  const key = createPrivateKey({ key: { ...publicJwk(pair), d: pair.d }, format: 'jwk' })
  return `${data}.${sign('sha256', Buffer.from(data), { key, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`
}

/** The shared secret as a JWK has it. @param {string} secret */
export const encodedSecret = secret => Buffer.from(secret).toString('base64url')

/**
 * The key variables of each server. @param {SupabaseSigning} signing @param {SigningKeyPair & { secret: string, k: string }} keys
 *   as references to the lab's variables; `k`: {@link encodedSecret} of `secret`
 * @returns {{ auth: Record<string, string>, rest: Record<string, string>, storage: Record<string, string> }}
 */
export function signingVariables(signing, { secret, k, d, ...pair }) {
  const shared = { auth: { GOTRUE_JWT_SECRET: secret }, rest: { PGRST_JWT_SECRET: secret }, storage: { AUTH_JWT_SECRET: secret } }
  if (signing === 'legacy_secret') return shared
  const open = publicJwk(pair)
  const legacy = { kty: 'oct', alg: 'HS256', k }
  return {
    auth: {
      ...shared.auth,
      GOTRUE_JWT_KEYS: JSON.stringify([{ ...open, d, key_ops: ['sign', 'verify'] }, { ...legacy, key_ops: ['verify'] }]),
    },
    rest: { PGRST_JWT_SECRET: JSON.stringify({ keys: [open, legacy] }) },
    storage: { ...shared.storage, JWT_JWKS: JSON.stringify({ keys: [open] }) },
  }
}
