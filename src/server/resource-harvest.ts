/**
 * Pure HTTP exchange object-identifier harvesting helpers (v5 M2.1).
 *
 * Extracted from `store.ts` as a standalone leaf module (pure text primitives only) and
 * re-exported by `store.ts` for full backward compatibility.
 */
import {
  everyChar,
  isAsciiAlnum,
  isAsciiDigit,
  isAsciiHex,
  isAsciiLetter,
  isAsciiLower,
  isAsciiUpper,
  isSpaceChar,
  isUrlSafeChar,
  leadingRun,
  someChar,
  type CharTest,
} from './core/text/ascii-chars.ts'

export interface ResourceSampleRow {
  id: string
  runId: string
  ownerPersona: string
  resourceKey: string
  /** Collection the id belongs to (e.g. `/invoices`); absent on legacy rows (treated as `''`). */
  collectionPath?: string
  resourceId: string
  origin: string
  endpoint: string
  method: string
  mediaType: string | null
  authenticated: boolean
  createdAt: number
  updatedAt: number
}

export const RESOURCE_STATIC_ASSET_RE = /\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|pdf)(?:\?|$)/i
/** Sentinel path / field values that name a view or literal, never an object (compared lowercase). */
const RESOURCE_IGNORED_VALUES: Readonly<Record<string, true>> = {
  true: true, false: true, null: true, undefined: true, default: true, self: true, me: true, current: true,
  none: true, all: true, new: true, list: true, index: true, health: true, status: true, public: true,
  latest: true, recent: true, summary: true, search: true, create: true,
}
const RESOURCE_SECRET_VALUE_RE = /(?:eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|-----BEGIN [^-\n]*PRIVATE KEY-----|^Bearer\s)/i

/** Crockford base32 (ULID) alphabet, either case: digits and letters except I, L, O, U. */
const isCrockford: CharTest = ch => {
  if (isAsciiDigit(ch)) return true
  if (!isAsciiLetter(ch)) return false
  const up = ch!.toUpperCase()
  return up !== 'I' && up !== 'L' && up !== 'O' && up !== 'U'
}
const lengthIn = (text: string, min: number, max: number): boolean => text.length >= min && text.length <= max

/** RFC 9562 UUID text form: 8-4-4-4-12 hex groups. */
function isUuid(value: string): boolean {
  if (value.length !== 36) return false
  for (let i = 0; i < value.length; i += 1) {
    const dash = i === 8 || i === 13 || i === 18 || i === 23
    if (dash ? value[i] !== '-' : !isAsciiHex(value[i])) return false
  }
  return true
}
const isMongoObjectId = (value: string): boolean => value.length === 24 && everyChar(value, isAsciiHex)
const isUlid = (value: string): boolean => value.length === 26 && everyChar(value, isCrockford)
const isNanoId = (value: string): boolean => lengthIn(value, 12, 21) && everyChar(value, isUrlSafeChar)
const isHashId = (value: string): boolean =>
  lengthIn(value, 6, 32) && everyChar(value, isAsciiAlnum) && someChar(value, isAsciiDigit) && someChar(value, isAsciiLetter)
const isNumericId = (value: string): boolean => lengthIn(value, 1, 18) && everyChar(value, isAsciiDigit)
/**
 * Typed-prefix ids (`cus_9fQ2`, `invoice_42`): an alphabetic type prefix (1-12 letters), `_`, then a URL-safe opaque
 * body (2-64 chars) that carries a digit. Purely structural: the prefix spelling never matters, so no per-resource
 * prefix vocabulary.
 */
function isPrefixedId(value: string): boolean {
  const prefix = leadingRun(value, isAsciiLetter)
  if (prefix < 1 || prefix > 12 || value[prefix] !== '_') return false
  const body = value.slice(prefix + 1)
  return lengthIn(body, 2, 64) && everyChar(body, isUrlSafeChar) && someChar(body, isAsciiDigit)
}
/** A lowercase letter immediately followed by an uppercase one (`camelCase` hump). */
function hasCamelHump(value: string): boolean {
  for (let i = 1; i < value.length; i += 1) if (isAsciiLower(value[i - 1]) && isAsciiUpper(value[i])) return true
  return false
}
/** `decodeURIComponent` of one path segment; the raw segment when it is not valid percent-encoding. */
export function decodePathSegment(segment: string): string {
  try {
    return decodeURIComponent(segment)
  } catch {
    return segment
  }
}

/**
 * True when a string looks like an opaque object identifier (never a credential). Supports
 * 1-digit numeric ids, UUIDs, 24-hex Mongo ObjectIDs, ULIDs, NanoIDs, hashids and prefixed ids.
 */
export function isOpaqueResourceId(raw: string, opts?: { keyed?: boolean }): boolean {
  const value = raw.trim()
  if (!value || value.length > 64) return false
  if (someChar(value, isSpaceChar) || someChar(value, ch => ch === '/' || ch === '?' || ch === '#')) return false
  if (Object.hasOwn(RESOURCE_IGNORED_VALUES, value.toLowerCase())) return false
  if (RESOURCE_SECRET_VALUE_RE.test(value)) return false
  if (isUuid(value) || isMongoObjectId(value) || isUlid(value) || isPrefixedId(value) || isNumericId(value)) return true
  if (isNanoId(value)) {
    // Path segments that are ordinary words should not be mistaken for NanoIDs; mixed case, a digit
    // or an underscore/url-safe separator is a strong opaque-id signal.
    if (opts?.keyed || someChar(value, ch => isAsciiDigit(ch) || ch === '_') || hasCamelHump(value)) return true
  }
  return isHashId(value)
}

/**
 * Normalize the collection a harvested identifier belongs to. Trailing opaque id segments are
 * dropped so `/invoices/42` and `/invoices` share the `/invoices` collection, while `/orders`
 * and `/tickets` never collide on a shared `id` field name.
 */
export function collectionPathFor(endpoint: string): string {
  const bare = (endpoint.split('?')[0]?.split('#')[0] ?? '').trim()
  const segments = bare.split('/').filter(Boolean)
  while (segments.length) {
    const last = decodePathSegment(segments[segments.length - 1]!)
    if (!isOpaqueResourceId(last)) break
    segments.pop()
  }
  const normalized = ('/' + segments.join('/')).slice(0, 512)
  return normalized === '/' ? '' : normalized
}
