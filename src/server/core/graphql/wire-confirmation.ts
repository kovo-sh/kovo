/**
 * Host-side GraphQL wire confirmation (non-kernel sibling of the single parser in `./lexer.ts`): a response proves a
 * GraphQL execution only by its media type AND a spec-shaped response envelope — never by the request path.
 */
import { safeJsonParse } from '../ports/store-primitives.ts'

const NOT_JSON: unique symbol = Symbol('not-json')
const RESPONSE_ENVELOPE_KEYS: ReadonlySet<string> = new Set(['data', 'errors', 'extensions'])
const GRAPHQL_RESPONSE_MEDIA_TYPES: ReadonlySet<string> = new Set([
  'application/graphql-response+json',
  'application/json',
])

const isPlainRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const isPositiveInt = (value: unknown): boolean =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= 1

/** Spec "Errors": a map with a string `message`; `locations` / `path`, when present, are well-formed. */
function isGraphqlErrorEntry(entry: unknown): boolean {
  if (!isPlainRecord(entry) || typeof entry.message !== 'string') return false
  const { locations, path } = entry
  if (
    locations !== undefined &&
    !(
      Array.isArray(locations) &&
      locations.every(
        loc => isPlainRecord(loc) && isPositiveInt(loc.line) && isPositiveInt(loc.column),
      )
    )
  ) {
    return false
  }
  return (
    path === undefined ||
    (Array.isArray(path) && path.every(seg => typeof seg === 'string' || Number.isSafeInteger(seg)))
  )
}

/** Spec "Response Format": only `data` / `errors` / `extensions`; `data` is a map or null; `errors` non-empty when present. */
function isGraphqlResponseEnvelope(value: unknown): boolean {
  if (!isPlainRecord(value) || Object.keys(value).some(key => !RESPONSE_ENVELOPE_KEYS.has(key)))
    return false
  const hasData = Object.hasOwn(value, 'data')
  const { data, errors, extensions } = value
  if (hasData && data !== null && !isPlainRecord(data)) return false
  if (extensions !== undefined && !isPlainRecord(extensions)) return false
  if (errors === undefined) return hasData && data !== null
  return Array.isArray(errors) && errors.length > 0 && errors.every(isGraphqlErrorEntry)
}

/**
 * Wire confirmation that a response came from a GraphQL execution: a JSON media type (`application/graphql-response+json`
 * or legacy `application/json`) AND a body that is a spec-shaped response envelope (or a non-empty batch of them).
 * Media type alone never confirms; neither does a path. Callers pair it with a parsed request document.
 */
export function isWireConfirmedGraphqlResponse(contentType: string, body: string): boolean {
  const essence = (contentType.split(';', 1)[0] ?? '').trim().toLowerCase()
  if (!GRAPHQL_RESPONSE_MEDIA_TYPES.has(essence)) return false
  const parsed = safeJsonParse<unknown>(body, NOT_JSON)
  if (Array.isArray(parsed)) return parsed.length > 0 && parsed.every(isGraphqlResponseEnvelope)
  return isGraphqlResponseEnvelope(parsed)
}
