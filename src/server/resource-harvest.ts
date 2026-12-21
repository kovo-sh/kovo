/**
 * Pure HTTP exchange object-identifier harvesting helpers (v5 M2.1).
 *
 * Extracted from `store.ts` as a standalone leaf module (pure text primitives only) and
 * re-exported by `store.ts` for full backward compatibility.
 */
import {
  asciiLower,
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

export interface ExtractedResourceRef {
  /** Opaque object identifier observed in a path, JSON/GraphQL body, HTML link or redirect. */
  resourceId: string
  /** Concrete (or link) endpoint that exposed the identifier. */
  endpoint: string
  method: string
  /** Field/segment that carried the identifier, e.g. `invoiceId` or `path:invoices`. */
  field: string
}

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

export interface ResourceHarvestExchange {
  origin: string
  method: string
  pathAndQuery: string
  personaHandle?: string | null
  status: number
  mediaType: string
  body: string
  respHeaders?: Record<string, string> | null
}

export const RESOURCE_STATIC_ASSET_RE = /\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|pdf)(?:\?|$)/i
/** Sentinel path / field values that name a view or literal, never an object (compared lowercase). */
const RESOURCE_IGNORED_VALUES: Readonly<Record<string, true>> = {
  true: true, false: true, null: true, undefined: true, default: true, self: true, me: true, current: true,
  none: true, all: true, new: true, list: true, index: true, health: true, status: true, public: true,
  latest: true, recent: true, summary: true, search: true, create: true,
}
/** Field names that carry an identifier in their own right (compared ASCII-lowercase). */
const RESOURCE_ID_KEY_WORDS: Readonly<Record<string, true>> = { id: true, uuid: true, guid: true, ref: true, slug: true }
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
/** `[A-Za-z][A-Za-z0-9]*` (non-empty identifier stem). */
const isAlnumStem = (stem: string): boolean => stem.length > 0 && isAsciiLetter(stem[0]) && everyChar(stem, isAsciiAlnum)
/**
 * Identifier-carrying field name: `id` / `uuid` / `guid` / `ref` / `slug`, or a letter-led stem ending in `id`
 * (`invoiceId`, `ownerid`, `owner-id`, `owner_id`, `org_member_id`), ASCII case-insensitive.
 */
function isIdKey(key: string): boolean {
  const lower = asciiLower(key)
  if (Object.hasOwn(RESOURCE_ID_KEY_WORDS, lower)) return true
  if (!lower.endsWith('id')) return false
  const stem = lower.slice(0, -2)
  if (stem.endsWith('-')) return isAlnumStem(stem.slice(0, -1))
  if (stem.endsWith('_')) {
    const head = stem.slice(0, -1)
    return head.length > 0 && isAsciiLetter(head[0]) && everyChar(head, ch => isAsciiAlnum(ch) || ch === '_')
  }
  return isAlnumStem(stem)
}
/** API version segment `v<digits>` (`v1`, `V2`). */
const isVersionSegment = (segment: string): boolean =>
  segment.length > 1 && (segment[0] === 'v' || segment[0] === 'V') && everyChar(segment.slice(1), isAsciiDigit)
/** Collection segment preceding an id: letter-led, URL-safe, at most 41 chars. */
const isCollectionSegment = (segment: string): boolean =>
  lengthIn(segment, 1, 41) && isAsciiLetter(segment[0]) && everyChar(segment, isUrlSafeChar)
/** Link schemes that never navigate to a same-origin resource. */
const NON_NAVIGABLE_SCHEMES: Readonly<Record<'javascript' | 'data' | 'mailto', true>> = {
  javascript: true,
  data: true,
  mailto: true,
}
function hasNonNavigableScheme(candidate: string): boolean {
  const colon = candidate.indexOf(':')
  return colon > 0 && Object.hasOwn(NON_NAVIGABLE_SCHEMES, asciiLower(candidate.slice(0, colon)))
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

function sameOriginPath(raw: string, origin: string): string | null {
  const candidate = raw.trim()
  if (!candidate || candidate.startsWith('#') || hasNonNavigableScheme(candidate)) return null
  try {
    const base = new URL(origin)
    const parsed = new URL(candidate, base)
    if (parsed.origin !== base.origin) return null
    return `${parsed.pathname}${parsed.search}`
  } catch {
    return null
  }
}

/**
 * Extract object identifiers from an HTTP exchange. Bounded and redaction-safe: static assets,
 * secrets and ignored sentinel values are never returned. Unauthenticated responses are included
 * because they can leak identifiers that later enable cross-persona BOLA chains.
 */
export function extractResourceRefsFromExchange(ex: ResourceHarvestExchange): ExtractedResourceRef[] {
  if (ex.status < 200 || ex.status >= 400) return []
  if (RESOURCE_STATIC_ASSET_RE.test(ex.pathAndQuery) || ex.pathAndQuery.startsWith('/_next/static/')) return []

  const found: ExtractedResourceRef[] = []
  const seen = new Set<string>()
  const push = (rawId: string, endpoint: string, field: string) => {
    const clean = rawId.trim()
    if (!clean || !isOpaqueResourceId(clean, { keyed: !field.startsWith('path:') && !field.startsWith('href:') && !field.startsWith('location:') })) return
    if (found.length >= 16) return
    const key = `${endpoint}|${clean}`
    if (seen.has(key)) return
    seen.add(key)
    found.push({ resourceId: clean, endpoint, method: ex.method.toUpperCase(), field })
  }
  const pushPath = (pathAndQuery: string, fieldPrefix: string) => {
    const beforeQuery = pathAndQuery.split('?')[0]
    if (beforeQuery === undefined) return
    const bare = beforeQuery.split('#')[0] || '/'
    const segments = bare.split('/').filter(Boolean)
    for (let i = 1; i < segments.length; i += 1) {
      const rawValue = segments[i]
      const rawPrevious = segments[i - 1]
      if (rawValue === undefined || rawPrevious === undefined) continue
      const value = decodePathSegment(rawValue)
      const previous = decodePathSegment(rawPrevious)
      if (isVersionSegment(previous)) continue
      if (!isCollectionSegment(previous)) continue
      if (!isOpaqueResourceId(value)) continue
      push(value, bare, `${fieldPrefix}${previous}`)
    }
  }

  pushPath(ex.pathAndQuery, 'path:')

  // Redirect / creation Location headers commonly reveal the canonical item URL and its id.
  const location = Object.entries(ex.respHeaders ?? {})
    .find(([name]) => name.toLowerCase() === 'location')?.[1]
  if (location && (ex.status === 201 || (ex.status >= 300 && ex.status < 400))) {
    const near = sameOriginPath(location, ex.origin)
    if (near) pushPath(near, 'location:')
  }

  if (ex.mediaType.toLowerCase().includes('json') && ex.body && ex.body.length <= 512 * 1024) {
    try {
      const parsed = JSON.parse(ex.body) as unknown
      const basePath = ex.pathAndQuery.split('?')[0] || '/'
      const graphql = asciiLower(ex.pathAndQuery).includes('graphql') ||
        Boolean(parsed && typeof parsed === 'object' && 'data' in (parsed as Record<string, unknown>) &&
          ('errors' in (parsed as Record<string, unknown>) || !Array.isArray(parsed)))
      const maxDepth = graphql ? 24 : 8
      const walk = (node: unknown, depth: number, parentKey: string) => {
        if (depth > maxDepth || found.length >= 16 || !node || typeof node !== 'object') return
        if (Array.isArray(node)) {
          for (const item of node.slice(0, graphql ? 12 : 5)) walk(item, depth + 1, parentKey)
          return
        }
        for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
          if (found.length >= 16) break
          if (isIdKey(key)) {
            if (typeof val === 'string') push(val, basePath, key)
            else if (typeof val === 'number' && Number.isInteger(val) && val >= 0) push(String(val), basePath, key)
          } else if (val && typeof val === 'object') {
            // Objects keyed by id, e.g. {"invoices": {"<objectId>": {...}}}.
            if (isOpaqueResourceId(key, { keyed: true }) && !parentKey) push(key, basePath, `key:${parentKey || 'map'}`)
            walk(val, depth + 1, key)
          }
        }
      }
      walk(parsed, 1, '')
    } catch {
      // Non-JSON or truncated body: fall through to markup extraction.
    }
  }

  if (asciiLower(ex.mediaType).includes('html') || /<a\b[^>]+href=/i.test(ex.body)) {
    for (const match of ex.body.matchAll(/<a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)) {
      if (found.length >= 16) break
      const href = match[1] ?? match[2] ?? ''
      const near = sameOriginPath(href, ex.origin)
      if (near) pushPath(near, 'href:')
    }
  }

  return found
}

