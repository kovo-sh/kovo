// Signed tokens (JWT, RS256 only). Reading is strict: exactly three parts, each in its one canonical base64url form, so a
// token with a changed last character is refused even where that character carries unused bits.
import { sign, verify } from 'node:crypto'

/**
 * @typedef {import('node:crypto').KeyObject} KeyObject
 * @typedef {{ header: Record<string, unknown>, claims: Record<string, any>, signedPart: string, signature: Buffer }} Jwt
 */

/** @param {unknown} value @returns {value is Record<string, unknown>} */
export const isObject = value => typeof value === 'object' && value !== null && !Array.isArray(value)

/** @param {string} text @returns {Buffer | null} the bytes, or null when `text` is not their canonical form */
export function fromBase64Url(text) {
  const bytes = Buffer.from(text, 'base64url')
  return bytes.toString('base64url') === text ? bytes : null
}

/** @param {string} part */
function jsonPart(part) {
  const bytes = fromBase64Url(part)
  if (bytes === null) return null
  try {
    const value = JSON.parse(bytes.toString('utf8'))
    return isObject(value) ? value : null
  } catch {
    return null
  }
}

/**
 * What a token says of itself, whatever its header and its signature are worth. @param {string} token
 * @returns {Record<string, unknown> | null} null: not three parts in the letters of base64url, or the middle one is no object
 */
export function saidClaims(token) {
  const claims = /^[\w-]+\.([\w-]+)\.[\w-]*$/.exec(token)?.[1]
  return claims === undefined ? null : jsonPart(claims)
}

/** Read a token without trusting it. @param {string} token @returns {Jwt | null} null: not a token */
export function readJwt(token) {
  const parts = token.split('.')
  if (parts.length !== 3) return null
  const header = jsonPart(parts[0])
  const claims = jsonPart(parts[1])
  const signature = fromBase64Url(parts[2])
  if (header === null || claims === null || signature === null) return null
  return { header, claims, signedPart: `${parts[0]}.${parts[1]}`, signature }
}

/** @param {Jwt} jwt @param {KeyObject} publicKey */
export function isSignedBy(jwt, publicKey) {
  if (jwt.header.alg !== 'RS256' || jwt.header.crit !== undefined || jwt.signature.length === 0) return false
  return verify('sha256', Buffer.from(jwt.signedPart), publicKey, jwt.signature)
}

/** @param {Record<string, unknown>} header @param {Record<string, unknown>} claims @param {KeyObject} privateKey */
export function signJwt(header, claims, privateKey) {
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const signedPart = `${part({ alg: 'RS256', ...header })}.${part(claims)}`
  return `${signedPart}.${sign('sha256', Buffer.from(signedPart), privateKey).toString('base64url')}`
}
