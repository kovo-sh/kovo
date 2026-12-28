/**
 * THE made-up credential: what Kovo sends in place of a real one to see whether an app checks it (`persona-token-discovery.ts`
 * for the token of a JSON sign-in, `made-up-account.ts` for a whole account). An app that answers both alike checks nothing.
 *
 * It keeps the outer form (length, separators, a letter prefix such as `sk_live_`, a UUID, hex, the three parts of a JWT with
 * its header, dates, issuer and audience), so an app refuses it for being unknown and not for its form. It names nobody: every
 * character that could is random, a value too short to be unguessable is made longer, and so is a number in a claim. A user
 * name or token id beside the secret is made up as well, so no app can put the refused attempt on somebody's account.
 */
import { randomBytes, randomInt, randomUUID } from 'node:crypto'
import { credentialRemainder, parseAuthCredentials } from '../../core/http/auth-credentials.ts'
import { decodeJwtClaims, isJwtShaped } from './auth-credential-codec.ts'

/** Random characters every made-up value has at least: nobody holds it by chance. */
const UNGUESSABLE_CHARS = 16

const DIGITS = '0123456789'
const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const HEX = `${DIGITS}abcdef`

const pick = (alphabet: string): string => alphabet[randomInt(alphabet.length)]!

// @syntactic-regex: rfc RFC 9562 §4 UUID text form, versions 1 to 8
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

/** The words before the secret (`sk_live_`): as many as leave an unguessable rest, and the first one in any case. */
function prefixOf(value: string): string {
  const words = value.match(/[A-Za-z]+[_-]/gy) ?? []
  while (words.length > 1 && value.length - words.join('').length < UNGUESSABLE_CHARS) words.pop()
  return words.join('')
}

/** A random character of the same class; `hex` keeps a hexadecimal value one. */
function like(char: string, hex: boolean): string {
  const lower = hex ? pick(HEX) : /[0-9]/.test(char) ? pick(DIGITS) : pick(LOWER)
  return /[A-Z]/.test(char) ? lower.toUpperCase() : lower
}

/** Every letter and digit random, separators and percent-escapes in place. */
function madeUpText(value: string): string {
  const prefix = prefixOf(value)
  // An escape is one part: a changed one would no longer decode.
  const parts = value.slice(prefix.length).match(/%[0-9A-Fa-f]{2}|[\s\S]/g) ?? []
  const isRandom = (part: string) => /^[A-Za-z0-9]$/.test(part)
  const own = parts.filter(isRandom)
  // A short word such as `ada` is no hexadecimal token.
  const hex =
    own.length >= UNGUESSABLE_CHARS && /^(?=.*[0-9])(?:[0-9a-f]+|[0-9A-F]+)$/.test(own.join(''))
  const made = parts.map(part => (isRandom(part) ? like(part, hex) : part))
  const last = parts.findLastIndex(isRandom)
  const missing = Math.max(0, UNGUESSABLE_CHARS - own.length)
  const longer = Array.from({ length: missing }, () => like(parts[last] ?? 'a', hex))
  made.splice(last + 1, 0, ...longer)
  return prefix + made.join('')
}

/** RFC 7519 §4.1 claims that say when and where a token holds, never whose it is. */
const IMPERSONAL_CLAIMS: ReadonlySet<string> = new Set(['iss', 'aud', 'exp', 'nbf', 'iat'])

function madeUpClaim(claim: unknown): unknown {
  if (typeof claim === 'string') return madeUpText(claim)
  // Any small number may be somebody's id.
  if (typeof claim === 'number') return randomInt(2 ** 47, 2 ** 48 - 1)
  if (Array.isArray(claim)) return claim.map(madeUpClaim)
  if (typeof claim !== 'object' || claim === null) return claim
  return Object.fromEntries(Object.entries(claim).map(([name, of]) => [name, madeUpClaim(of)]))
}

/** The same (public) header, dates, issuer and audience for a made-up person; an unsigned token stays unsigned. */
function madeUpJwt(token: string): string {
  const [header = '', , signature = ''] = token.split('.')
  const claims = Object.entries(decodeJwtClaims(token) ?? {}).map(([name, claim]) => [
    name,
    IMPERSONAL_CLAIMS.has(name) ? claim : madeUpClaim(claim),
  ])
  // A token that names nobody still gets an id of its own: unsigned, it would else be the real one.
  const named = { jti: randomUUID(), ...Object.fromEntries(claims) }
  const length = signature === '' ? 0 : Math.max(UNGUESSABLE_CHARS, signature.length)
  const signed = randomBytes(length).toString('base64url').slice(0, length)
  return `${header}.${Buffer.from(JSON.stringify(named)).toString('base64url')}.${signed}`
}

/** A made-up value of the form of `value`: one token, key or cookie value. */
export function madeUpLike(value: string): string {
  if (isJwtShaped(value)) return madeUpJwt(value)
  if (UUID_RE.test(value)) return randomUUID()
  return madeUpText(value)
}

/** A made-up header value of the form of `value`: its scheme stays, and `Basic` gets a made-up user name and password. */
export function madeUpHeaderLike(value: string): string {
  const text = value.trim()
  const rest = credentialRemainder(text)
  if (rest === null) return madeUpLike(text)
  const kept = text.slice(0, text.length - rest.length)
  const credentials = parseAuthCredentials(text)
  if (credentials !== null && 'params' in credentials) {
    const params = credentials.params.map(({ name, value: own }) => {
      return `${name}="${madeUpText(own).replace(/["\\]/g, '\\$&')}"`
    })
    return kept + params.join(', ')
  }
  const pair = credentials?.scheme === 'basic' ? Buffer.from(rest, 'base64').toString() : ''
  const colon = pair.indexOf(':')
  if (colon < 0) return kept + madeUpLike(rest)
  const made = [pair.slice(0, colon), pair.slice(colon + 1)].map(madeUpText).join(':')
  return kept + Buffer.from(made).toString('base64')
}
