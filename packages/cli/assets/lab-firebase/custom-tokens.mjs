// Custom tokens: the app's own server signs one with the service account key to say who a user is.
import { isObject, isSignedBy, readJwt } from '../lab-sign-in/jwt.mjs'
import { Refusal } from './answers.mjs'
import { CLOCK_SECONDS } from './sessions.mjs'
import { refuseReservedClaims } from './users.mjs'

const AUDIENCE = 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit'
/** The longest life the record shows accepted. */
const MAX_SECONDS = 3660

/**
 * @param {string} token @param {import('./keys.mjs').LabKeys} keys @param {number} now in milliseconds
 * @returns {{ uid: string, claims: Record<string, unknown> }}
 */
export function readCustomToken(token, keys, now) {
  if (token.split('.').length !== 3)
    throw new Refusal('INVALID_CUSTOM_TOKEN', { detail: 'Invalid assertion format. 3 dot separated segments required.' })
  const jwt = readJwt(token)
  if (jwt === null || !isSignedBy(jwt, keys.account.publicKey)) throw new Refusal('INVALID_CUSTOM_TOKEN')
  const { iss, sub, aud, iat, exp, uid, claims = {}, tenant_id: tenant } = jwt.claims
  const at = now / 1000
  const isOurs = iss === keys.accountEmail && sub === keys.accountEmail && aud === AUDIENCE && tenant === undefined
  const isKeyRight = jwt.header.kid === undefined || jwt.header.kid === keys.account.id
  const isInTime =
    Number.isSafeInteger(iat) && Number.isSafeInteger(exp) && at < exp + CLOCK_SECONDS && iat <= at + CLOCK_SECONDS && exp - iat <= MAX_SECONDS
  if (!isOurs || !isKeyRight || !isInTime || !isObject(claims)) throw new Refusal('INVALID_CUSTOM_TOKEN')
  if (uid === undefined) throw new Refusal('MISSING_IDENTIFIER')
  if (typeof uid !== 'string' || uid.length < 1 || uid.length > 128)
    throw new Refusal('INVALID_IDENTIFIER', { detail: 'Invalid user ID length. Expect to have length between 1 and 128.' })
  refuseReservedClaims(claims)
  return { uid, claims }
}
