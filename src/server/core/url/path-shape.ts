/**
 * Route SHAPE normalizer (pure leaf, zero `src/server/*` imports): strips query / fragment, collapses repeated slashes,
 * drops the trailing slash, and folds concrete dynamic id segments (UUID / pure-numeric / hex id) to `:id`.
 * Shared by the v9 negative-knowledge cache, verify dedup keys, and the core app -> origin matcher.
 */

/** Canonical `:id` shape markers: UUIDs and pure-numeric IDs (hex ids: {@link isHexIdSegment}). */
const UUID_SEGMENT_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const NUMERIC_SEGMENT_RE = /^[0-9]+$/
const REPEATED_SLASH_RE = /\/{2,}/g

/**
 * Hex id: all hex chars and either >= 16 long, or 8..15 long mixing a digit with a hex letter. A shorter token
 * (`v2a1`, `c0ffee`) or an 8..15 char letters-only word (`feedface`) may name a literal route, so it never folds.
 */
function isHexIdSegment(segment: string): boolean {
  if (segment.length < 8) return false
  let hasDigit = false
  let hasHexLetter = false
  for (let i = 0; i < segment.length; i += 1) {
    const c = segment.charCodeAt(i)
    if (c >= 48 && c <= 57) hasDigit = true
    else if ((c >= 65 && c <= 70) || (c >= 97 && c <= 102)) hasHexLetter = true
    else return false
  }
  return segment.length >= 16 || (hasDigit && hasHexLetter)
}

function isDynamicIdSegment(segment: string): boolean {
  return (
    UUID_SEGMENT_RE.test(segment) || NUMERIC_SEGMENT_RE.test(segment) || isHexIdSegment(segment)
  )
}

/**
 * Normalize a raw request path into a route shape: strip query string & fragment, collapse
 * repeated slashes, drop the trailing slash (root `'/'` stays), and fold dynamic ID segments
 * (UUID / pure-numeric / hex id) into the canonical `':id'` marker.
 */
export function normalizePathTemplate(rawPath: string): string {
  const withoutQuery = rawPath.split('?')[0]!.split('#')[0]!
  const collapsed = withoutQuery.replace(REPEATED_SLASH_RE, '/')
  const segments = collapsed.split('/').filter(Boolean)
  if (segments.length === 0) return '/'
  const shaped = segments.map(segment => (isDynamicIdSegment(segment) ? ':id' : segment))
  return `/${shaped.join('/')}`
}
