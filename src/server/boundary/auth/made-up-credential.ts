/**
 * THE made-up credential: what Kovo sends in place of a real one to see whether an app checks it (`persona-token-discovery.ts`
 * for the token of a JSON sign-in, `made-up-account.ts` for a whole account). An app that answers both alike checks nothing.
 *
 * It keeps the outer form (length, separators, a letter prefix such as `sk_live_`, a UUID, hex, the three parts of a JWT with
 * its header, dates, issuer and audience), so an app refuses it for being unknown and not for its form. Every character that
 * names somebody is another, random one. A user name or token id beside the secret is made up as well, so no app can put the
 * refused attempt on the account. How long it may be depends on what it stands in for ({@link Size}).
 */
import { randomBytes, randomInt, randomUUID } from 'node:crypto'
import { credentialRemainder, parseAuthCredentials } from '../../core/http/auth-credentials.ts'
import { decodeJwtClaims, isJwtShaped } from './auth-credential-codec.ts'

/** Random characters every made-up value has at least: nobody holds it by chance. */
const UNGUESSABLE_CHARS = 16

/**
 * `unguessable` (what Kovo sends first): a part too short to be unguessable, or a number in a claim, is made longer, so it is
 * nobody's id. `same_length` (only once a server refused the longer one with a 431): never longer than the real one, so a
 * server with a header limit that takes the real one takes this one too; a short id in it may be somebody's.
 */
type Size = 'unguessable' | 'same_length'

const DIGITS = '0123456789'
const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const UPPER = LOWER.toUpperCase()
const HEX = [`${DIGITS}abcdef`, `${DIGITS}ABCDEF`]

const pick = (alphabet: string): string => alphabet[randomInt(alphabet.length)]!
/** A random character of `alphabet` other than `own`, so a made-up value is never the real one. */
function pickOther(alphabet: string, own: string): string {
  for (;;) {
    const char = pick(alphabet)
    if (char !== own) return char
  }
}
const within = (alphabet: string, text: Iterable<string>): boolean =>
  [...text].every(char => alphabet.includes(char))

export const hasDigit = (text: string): boolean => [...text].some(char => DIGITS.includes(char))

/** The words before the secret (`sk_live_`): as many as leave an unguessable rest, and the first one in any case. */
function prefixOf(value: string): string {
  let prefix = ''
  for (let at = 0; at < value.length; at += 1) {
    if (value[at] !== '_' && value[at] !== '-') continue
    const word = value.slice(prefix.length, at)
    if (word === '' || !within(LOWER + UPPER, word)) break
    if (prefix !== '' && value.length - (at + 1) < UNGUESSABLE_CHARS) break
    // With nothing to make up after it, the word is the value and no prefix.
    if (![...value.slice(at + 1)].some(char => classOf(char) !== null)) break
    prefix = value.slice(0, at + 1)
  }
  return prefix
}

/** The characters a letter or digit may be replaced with; null for a separator or an escape, which stays. */
const classOf = (part: string): string | null =>
  [DIGITS, LOWER, UPPER].find(alphabet => part.length === 1 && alphabet.includes(part)) ?? null

/** Every letter and digit random, separators and percent-escapes in place (a changed escape would no longer decode). */
function madeUpText(value: string, size: Size): string {
  const prefix = prefixOf(value)
  // @syntactic-regex: rfc RFC 3986 §2.1 pct-encoded, or any other single character
  const parts = value.slice(prefix.length).match(/%[0-9A-Fa-f]{2}|[\s\S]/g) ?? []
  const own = parts.filter(part => classOf(part) !== null)
  // A short word such as `ada` is no hexadecimal token.
  const isHex = own.length >= UNGUESSABLE_CHARS && hasDigit(own.join(''))
  const hex = isHex
    ? HEX.find(alphabet => !within(DIGITS, own) && within(alphabet, own))
    : undefined
  const like = (part: string): string => {
    const alphabet = classOf(part)
    return alphabet === null ? part : pickOther(hex ?? alphabet, part)
  }
  const made = parts.map(like)
  const last = parts.findLastIndex(part => classOf(part) !== null)
  const missing = size === 'same_length' ? 0 : Math.max(0, UNGUESSABLE_CHARS - own.length)
  made.splice(last + 1, 0, ...Array.from({ length: missing }, () => like(parts[last] ?? 'a')))
  return prefix + made.join('')
}

function madeUpNumber(value: number, size: Size): number {
  // Any small number may be somebody's id.
  if (size === 'unguessable') return randomInt(2 ** 47, 2 ** 48 - 1)
  const [digits = '', exponent] = String(value).split('e')
  const first = digits.startsWith('-') ? 1 : 0
  const made = [...digits].map((char, at) => {
    if (classOf(char) === null) return char
    if (at !== first) return pickOther(DIGITS, char)
    // The zero of `0.5` stays; no other number starts with one, and none with a 9 that could round up to one more digit.
    return digits[at + 1] === '.' && char === '0' ? char : pickOther('12345678', char)
  })
  return Number(made.join('') + (exponent === undefined ? '' : `e${exponent}`))
}

function madeUpClaim(claim: unknown, size: Size): unknown {
  if (typeof claim === 'string') return madeUpText(claim, size)
  if (typeof claim === 'number') return madeUpNumber(claim, size)
  if (Array.isArray(claim)) return claim.map(of => madeUpClaim(of, size))
  if (typeof claim !== 'object' || claim === null) return claim
  return Object.fromEntries(
    Object.entries(claim).map(([name, of]) => [name, madeUpClaim(of, size)]),
  )
}

const payloadOf = (claims: readonly (readonly [string, unknown])[]): string =>
  Buffer.from(JSON.stringify(Object.fromEntries(claims))).toString('base64url')

/**
 * The same (public) header for a made-up person; an unsigned token stays unsigned. The RFC 7519 §4.1 claims that say when
 * and where a token holds, never whose it is, stay as they are.
 */
function madeUpJwt(token: string, size: Size): string {
  const [header = '', payload = '', signature = ''] = token.split('.')
  const { iss, aud, exp, nbf, iat, ...personal } = decodeJwtClaims(token) ?? {}
  const claims: [string, unknown][] = [
    ...Object.entries({ iss, aud, exp, nbf, iat }),
    // A token that names nobody still gets an id of its own: unsigned, it would else be the real one.
    ...(size === 'unguessable' ? [['jti', randomUUID()] satisfies [string, string]] : []),
    ...Object.entries(personal).map(([name, of]): [string, unknown] => [
      name,
      madeUpClaim(of, size),
    ]),
  ]
  let made = payloadOf(claims)
  // Only a number the app wrote shorter than JSON.stringify does (`1e20`) can make the claims longer.
  while (size === 'same_length' && made.length > payload.length && claims.pop())
    made = payloadOf(claims)
  const least = signature === '' || size === 'same_length' ? 0 : UNGUESSABLE_CHARS
  // Whole bytes, never a text cut to a length: the unused bits of a cut one's last character are no base64url (RFC 4648 §3.5), and a
  // server may refuse that in another way than an unknown signature.
  const bytes = Math.floor((Math.max(least, signature.length) * 3) / 4)
  const signed = randomBytes(bytes).toString('base64url')
  return `${header}.${made}.${signed}`
}

function madeUpValue(value: string, size: Size): string {
  if (isJwtShaped(value)) return madeUpJwt(value, size)
  // @syntactic-regex: rfc RFC 9562 §4 UUID text form
  if (/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value)) return randomUUID()
  return madeUpText(value, size)
}

/**
 * A made-up token of the form of `value` for a server that found the unguessable one too long: never longer than `value`
 * unless `value` itself is too short to be unguessable. A short id in it may be somebody's.
 */
export const madeUpLikeFitting = (value: string): string =>
  madeUpValue(value, value.length < UNGUESSABLE_CHARS ? 'unguessable' : 'same_length')

/** A made-up value of the form of `value` (a token, a key, a cookie value) whose ids are nobody's; it may be longer. */
export const madeUpAccountValue = (value: string): string => madeUpValue(value, 'unguessable')

/** A made-up header value of the form of `value`: its scheme stays, and `Basic` gets a made-up user name and password. */
export function madeUpHeaderLike(value: string): string {
  const text = value.trim()
  const rest = credentialRemainder(text)
  if (rest === null) return madeUpAccountValue(text)
  const kept = text.slice(0, text.length - rest.length)
  const credentials = parseAuthCredentials(text)
  if (credentials !== null && 'params' in credentials) {
    // JSON escapes `"` and `\` as an RFC 9110 §5.6.4 quoted-string does.
    const params = credentials.params.map(
      ({ name, value: own }) => `${name}=${JSON.stringify(madeUpText(own, 'unguessable'))}`,
    )
    return kept + params.join(', ')
  }
  const pair = credentials?.scheme === 'basic' ? Buffer.from(rest, 'base64').toString() : ''
  const colon = pair.indexOf(':')
  if (colon < 0) return kept + madeUpAccountValue(rest)
  const made = [pair.slice(0, colon), pair.slice(colon + 1)]
    .map(part => madeUpText(part, 'unguessable'))
    .join(':')
  return kept + Buffer.from(made).toString('base64')
}
