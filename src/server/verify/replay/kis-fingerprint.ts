/**
 * The spelling of every sealed value of a KIS capsule: an equality-preserving fingerprint in the shape the kernel reads.
 *
 * Most credentials are opaque to the kernel and become one bare fingerprint. Two are structured evidence, so their seal
 * keeps the structure and nothing else:
 *  - a compact JWS (`readJws`): signed or unsecured, canonical or not, claims object or not. The header, claims and
 *    signature are the host's own text; the only trace of the token is the fingerprint of the whole of it;
 *  - an RFC 7617 `user-id ":" password` pair: each half is sealed on its own, so a key relayed as either half still equals
 *    the seal of that key in the body that issued it.
 *
 * Every seal is a pure function of the value, and sealing a sealed value yields it again. Zero I/O.
 */
import { createHash } from 'node:crypto'
import { JWT_RE } from '../../../secret-redaction.ts'
import { type JoseReading, readJws } from '../../kernel/support/jwt-wire-carrier.ts'
import { isWireIdentityValue } from '../../kernel/support/wire-identity-floor.ts'

const PLACEHOLDER = '[redacted]'

/** The one minted fingerprint spelling: every char is unreserved, so a value reads the same in a JSON string, a header, a
 * cookie, a multipart part and a (percent-encoded) URL or form. */
const FINGERPRINT_PREFIX = 'kis-fp-'
// @syntactic-regex: canary `fingerprintOf()` grammar (`kis-fp:` is read from older capsules) plus the broker's `[redacted:<slot>]`
const SEALED_RE = /kis-fp[-:](?:[0-9a-f]{16}|[g-v]{16})|\[redacted:[^\]\s"'&;]+\]/g
/** Whether `value` is one fingerprint this module minted. */
const isMinted = (value: string): boolean =>
  // @syntactic-regex: canary `fingerprintOf()` grammar, one whole minted value
  /^kis-fp-(?:[0-9a-f]{16}|[g-v]{16})$/.test(value)

type Span = readonly [start: number, end: number]

/** The digest spelled in letters alone (`g`..`v`, disjoint from hex). */
const inLetters = (hex: string): string =>
  [...hex].map(c => String.fromCharCode(0x67 + Number.parseInt(c, 16))).join('')

/**
 * Whether the kernel may read an issued handle in `value`: a run of its value characters on the wire identity floor, or
 * a bare decimal, which is as likely an object id (it keeps the mark: a veto that reads one is never lost).
 */
const mayReadAsHandle = (value: string): boolean =>
  // @syntactic-regex: rfc RFC 5234 DIGIT, a whole decimal
  /^[0-9]+$/.test(value) ||
  // @syntactic-regex: rfc RFC 5234 DIGIT / upper-case ALPHA
  (/[0-9A-Z]/.test(value) &&
    // @syntactic-regex: lexer the kernel's `isValueChar` (`off-wire-handle-hop.ts`), complemented
    value.split(/[^A-Za-z0-9_.:@+-]+/).some(isWireIdentityValue))

const digestOf = (value: string): string =>
  createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 16)

/**
 * `value` as its stable fingerprint; an empty or already sealed one is itself (sealing is idempotent). The kernel reads
 * a digit as the mark of an issued handle, so a value it reads no handle in (a word, a short `t-1`) keeps a digit-free
 * fingerprint: it never turns into a handle on replay.
 */
export function fingerprintOf(value: string): string {
  if (value === '' || isSealedWhole(value)) return value
  const hex = digestOf(value)
  return `${FINGERPRINT_PREFIX}${mayReadAsHandle(value) ? hex : inLetters(hex)}`
}

/** The fingerprint of a text that decodes to no value: it may hide any handle, so it always carries the digit mark. */
export const undecodedFingerprintOf = (text: string): string =>
  text === '' || isSealedWhole(text) ? text : `${FINGERPRINT_PREFIX}${digestOf(text)}`

// ---- compact JWS ----------------------------------------------------------------------------------------------------

const base64url = (text: string): string => Buffer.from(text, 'utf8').toString('base64url')
const SIGNED_HEAD = base64url('{"alg":"sealed","typ":"kis-fp"}')
const UNSECURED_HEAD = base64url('{"alg":"none","typ":"kis-fp"}')

/** What the kernel reads of a compact JWS beyond its equality. */
interface JwsShape extends JoseReading {
  readonly hasSignature: boolean
}

const shapeOf = (token: string): JwsShape | null => {
  const reading = readJws(token)
  return reading === null ? null : { ...reading, hasSignature: !token.endsWith('.') }
}

/**
 * The sealed JWS of one shape. A fingerprint is 23 characters: with one more it is canonical base64url, with two it has
 * no canonical reading, as the segment it stands for had none.
 */
function jwsText({ unsecured, claimsObject, hasSignature }: JwsShape, fp: string): string {
  const head = unsecured === true ? UNSECURED_HEAD : SIGNED_HEAD
  const claims = claimsObject ? base64url(JSON.stringify({ kis: fp })) : `${fp}A`
  const signature = unsecured === null ? `${fp}AA` : hasSignature ? `${fp}A` : ''
  return `${head}.${claims}.${signature}`
}

/** The fingerprint a sealed JWS carries (`null`: not exactly one this module spelled). */
function jwsFingerprint(token: string): string | null {
  const shape = shapeOf(token)
  if (shape === null) return null
  const claims = token.split('.')[1]!
  const text = shape.claimsObject ? Buffer.from(claims, 'base64url').toString('utf8') : claims
  // @syntactic-regex: canary `fingerprintOf()` grammar
  const fp = text.match(SEALED_RE)?.[0] ?? ''
  return isMinted(fp) && jwsText(shape, fp) === token ? fp : null
}

function sealedJws(value: string): string | null {
  const shape = shapeOf(value)
  if (shape === null) return null
  return jwsFingerprint(value) === null ? jwsText(shape, fingerprintOf(value)) : value
}

// ---- RFC 7617 user-pass ---------------------------------------------------------------------------------------------

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
const isControl = (c: number): boolean => c < 0x20 || c === 0x7f

/** The `user-id ":" password` text a canonical base64 `value` (its padding may be left off) spells, else `null`. */
function userPassOf(value: string): readonly [user: string, password: string] | null {
  const bytes = Buffer.from(value, 'base64')
  const canonical = bytes.toString('base64')
  if (value === '' || (value !== canonical && value !== canonical.replaceAll('=', ''))) return null
  let text: string
  try {
    text = UTF8.decode(bytes)
  } catch (err) {
    if (err instanceof TypeError) return null // not UTF-8: no user-pass text, sealed opaque
    throw err
  }
  const colon = text.indexOf(':')
  if (colon < 0 || [...text].some(c => isControl(c.charCodeAt(0)))) return null
  return [text.slice(0, colon), text.slice(colon + 1)]
}

/** The halves of a user-pass credential (none for any other value), each one a credential of its own. */
export const userPassHalvesOf = (value: string): readonly string[] =>
  (userPassOf(value) ?? []).filter(half => half !== '')

function sealedUserPass(value: string, seal: (half: string) => string): string | null {
  const pair = userPassOf(value)
  if (pair === null) return null
  const sealed = Buffer.from(pair.map(seal).join(':'), 'utf8').toString('base64')
  return value.length % 4 === 0 ? sealed : sealed.replaceAll('=', '')
}

/** One whole credential value sealed in the shape the kernel reads; `sealHalf` seals each half of a user-pass pair. */
export const sealCredential = (value: string, sealHalf: (half: string) => string): string =>
  isSealedWhole(value)
    ? value
    : (sealedJws(value) ?? sealedUserPass(value, sealHalf) ?? fingerprintOf(value))

// ---- reading sealed text --------------------------------------------------------------------------------------------

/** The leading base64 of a sealed user-pass whose user-id is a fingerprint, and of one whose user-id is empty. */
const USER_PASS_HEADS = ['kis-fp', ':kis-f'].map(t => Buffer.from(t, 'utf8').toString('base64'))
// @syntactic-regex: canary `sealedUserPass()` grammar, led by the literal `USER_PASS_HEADS`
const USER_PASS_RE = /(?:a2lzLWZw|Omtpcy1m)[A-Za-z0-9+/]*={0,2}/g

/** Whether a structured candidate is nothing but fingerprints under the host's own framing. */
const isStructuredSeal = (text: string): boolean =>
  text.includes('.')
    ? jwsFingerprint(text) !== null
    : userPassHalvesOf(text).length > 0 && userPassHalvesOf(text).every(isMinted)

/** `[start, end)` of every sealed value in `text`: fingerprints, sealed JWS / user-pass credentials and named scrub
 * placeholders, which hold no secret. */
export function sealedSpansOf(text: string): readonly Span[] {
  const spans = (re: RegExp): Span[] =>
    [...text.matchAll(re)].map(m => [m.index, m.index + m[0].length] as const)
  // @syntactic-regex: canary `JWT_RE` / `USER_PASS_RE`, judged by `isStructuredSeal`
  const structured = [...spans(JWT_RE), ...spans(USER_PASS_RE)].filter(([s, e]) =>
    isStructuredSeal(text.slice(s, e)),
  )
  // @syntactic-regex: canary `SEALED_RE`
  const bare = spans(SEALED_RE).filter(([s]) => !structured.some(([a, b]) => s >= a && s < b))
  return [...structured, ...bare]
}

/** Whether `value` is one sealed value and nothing else. */
const isSealedWhole = (value: string): boolean =>
  sealedSpansOf(value).some(([start, end]) => start === 0 && end === value.length)

/** Whether the whole value is a scrub placeholder (a hidden value equals nothing: it is never fingerprinted). */
export const isScrubPlaceholder = (value: string): boolean =>
  value === PLACEHOLDER || (value.startsWith('[') && isSealedWhole(value))

const FOLDED_MARKS = ['kis-fp', SIGNED_HEAD, UNSECURED_HEAD, ...USER_PASS_HEADS].map(mark =>
  mark.toLowerCase(),
)
/** Whether lower-cased `text` shows a sealed credential, whichever spelling sealed it. */
export const showsSealedCredential = (text: string): boolean =>
  FOLDED_MARKS.some(mark => text.includes(mark))
