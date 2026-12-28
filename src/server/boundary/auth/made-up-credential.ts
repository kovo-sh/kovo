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
const UPPER = LOWER.toUpperCase()
const HEX = [`${DIGITS}abcdef`, `${DIGITS}ABCDEF`]

const pick = (alphabet: string): string => alphabet[randomInt(alphabet.length)]!
const within = (alphabet: string, text: Iterable<string>): boolean =>
  [...text].every(char => alphabet.includes(char))

export const hasDigit = (text: string): boolean => [...text].some(char => DIGITS.includes(char))

// @syntactic-regex: rfc RFC 9562 §4 UUID text form, versions 1 to 8
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

/** The words before the secret (`sk_live_`): as many as leave an unguessable rest, and the first one in any case. */
function prefixOf(value: string): string {
  let prefix = ''
  for (let at = 0; at < value.length; at += 1) {
    if (value[at] !== '_' && value[at] !== '-') continue
    const word = value.slice(prefix.length, at)
    if (word === '' || !within(LOWER + UPPER, word)) break
    if (prefix !== '' && value.length - (at + 1) < UNGUESSABLE_CHARS) break
    prefix = value.slice(0, at + 1)
  }
  return prefix
}

/** The characters a letter or digit may be replaced with; null for a separator or an escape, which stays. */
const classOf = (part: string): string | null =>
  [DIGITS, LOWER, UPPER].find(alphabet => part.length === 1 && alphabet.includes(part)) ?? null

// @syntactic-regex: rfc RFC 3986 §2.1 pct-encoded, or any other single character
const ESCAPE_OR_CHAR_RE = /%[0-9A-Fa-f]{2}|[\s\S]/g

/** Every letter and digit random, separators and percent-escapes in place (a changed escape would no longer decode). */
function madeUpText(value: string): string {
  const prefix = prefixOf(value)
  const parts = value.slice(prefix.length).match(ESCAPE_OR_CHAR_RE) ?? []
  const own = parts.filter(part => classOf(part) !== null)
  // A short word such as `ada` is no hexadecimal token.
  const isHex = own.length >= UNGUESSABLE_CHARS && hasDigit(own.join(''))
  const hex = isHex
    ? HEX.find(alphabet => !within(DIGITS, own) && within(alphabet, own))
    : undefined
  const like = (part: string): string => {
    const alphabet = classOf(part)
    return alphabet === null ? part : pick(hex ?? alphabet)
  }
  const made = parts.map(like)
  const last = parts.findLastIndex(part => classOf(part) !== null)
  const missing = Math.max(0, UNGUESSABLE_CHARS - own.length)
  made.splice(last + 1, 0, ...Array.from({ length: missing }, () => like(parts[last] ?? 'a')))
  return prefix + made.join('')
}

function madeUpClaim(claim: unknown): unknown {
  if (typeof claim === 'string') return madeUpText(claim)
  // Any small number may be somebody's id.
  if (typeof claim === 'number') return randomInt(2 ** 47, 2 ** 48 - 1)
  if (Array.isArray(claim)) return claim.map(madeUpClaim)
  if (typeof claim !== 'object' || claim === null) return claim
  return Object.fromEntries(Object.entries(claim).map(([name, of]) => [name, madeUpClaim(of)]))
}

/**
 * The same (public) header for a made-up person; an unsigned token stays unsigned. The RFC 7519 §4.1 claims that say when
 * and where a token holds, never whose it is, stay as they are.
 */
function madeUpJwt(token: string): string {
  const [header = '', , signature = ''] = token.split('.')
  const { iss, aud, exp, nbf, iat, ...personal } = decodeJwtClaims(token) ?? {}
  const made = Object.entries(personal).map(([name, claim]) => [name, madeUpClaim(claim)])
  // A token that names nobody still gets an id of its own: unsigned, it would else be the real one.
  const claims = { iss, aud, exp, nbf, iat, jti: randomUUID(), ...Object.fromEntries(made) }
  const length = signature === '' ? 0 : Math.max(UNGUESSABLE_CHARS, signature.length)
  const signed = randomBytes(length).toString('base64url').slice(0, length)
  return `${header}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.${signed}`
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
    // JSON escapes `"` and `\\` as an RFC 9110 §5.6.4 quoted-string does.
    const params = credentials.params.map(
      ({ name, value: own }) => `${name}=${JSON.stringify(madeUpText(own))}`,
    )
    return kept + params.join(', ')
  }
  const pair = credentials?.scheme === 'basic' ? Buffer.from(rest, 'base64').toString() : ''
  const colon = pair.indexOf(':')
  if (colon < 0) return kept + madeUpLike(rest)
  const made = [pair.slice(0, colon), pair.slice(colon + 1)].map(madeUpText).join(':')
  return kept + Buffer.from(made).toString('base64')
}
