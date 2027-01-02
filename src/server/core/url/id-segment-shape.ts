/**
 * Canonical concrete-ID path-segment shape predicates shared by the route-template normalizer
 * (`route-template.ts`), the finding-fingerprint endpoint template (`dedup/finding-fingerprint.ts`),
 * and the scope route pattern (`scope/policy-origins.ts`). Pure leaf module with zero `src/server/*`
 * imports. Each predicate reads one already-decoded path segment; normalizer-specific shapes
 * (opaque-token variants, prefixed-hex/ULID folding) stay with the normalizer that owns them.
 */

const UUID_SEGMENT_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const NUMERIC_SEGMENT_RE = /^\d+$/
const LONG_HEX_SEGMENT_RE = /^[0-9a-f]{16,}$/i
const PREFIXED_ID_SEGMENT_RE = /^[a-z]{2,10}_(?=[a-z]*[A-Z0-9]|[a-z]{16})[a-zA-Z0-9]{8,}$/
const REDACTED_PLACEHOLDER_SEGMENT_RE = /\[redacted(?::[^\]]*)?\]/i
const CAPABILITY_HANDLE_SEGMENT_RE = /^cap:[a-z0-9_.:-]+$/i

/** RFC 4122-shaped UUID (any version, case-insensitive). */
export function isUuidSegment(segment: string): boolean {
  return UUID_SEGMENT_RE.test(segment)
}

/** All-digit numeric ID. */
export function isNumericSegment(segment: string): boolean {
  return NUMERIC_SEGMENT_RE.test(segment)
}

const isDigitCode = (c: number): boolean => c >= 48 && c <= 57
const isAsciiLetter = (ch: string): boolean => (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')

const UUID_LENGTH = 36
/** One part of a file extension (`gz` of `.tar.gz`): ASCII letters and digits. */
const isExtensionPart = (part: string): boolean =>
  part !== '' && [...part].every(ch => isAsciiLetter(ch) || isDigitCode(ch.charCodeAt(0)))

/**
 * A UUID-named file (`<uuid>.html`, `<uuid>.tar.gz`) as `:id.<ext>`, its extension as spelled; `null` for any other segment.
 * Template and dedup identity only: `path-shape.ts` keeps such a file literal for same-page twin checks.
 */
export function uuidFileTemplateOf(segment: string): string | null {
  if (!isUuidSegment(segment.slice(0, UUID_LENGTH))) return null
  const ext = segment.slice(UUID_LENGTH)
  return ext.startsWith('.') && ext.slice(1).split('.').every(isExtensionPart) ? `:id${ext}` : null
}

/** A counter, bare or behind one run of letters (`7048323`, `inv_42`, `ORD-1042`): it names a row and holds no secret. */
export function isOrdinalSegment(segment: string): boolean {
  let start = segment.length
  while (start > 0 && isDigitCode(segment.charCodeAt(start - 1))) start -= 1
  if (start === segment.length) return false
  if (start === 0) return true
  const joined = segment[start - 1] === '-' || segment[start - 1] === '_'
  const prefix = segment.slice(0, joined ? start - 1 : start)
  return prefix !== '' && [...prefix].every(isAsciiLetter)
}

/** Hex run of 16+ characters (covers 24-hex document IDs and 32/40/64-hex digests). */
export function isLongHexSegment(segment: string): boolean {
  return LONG_HEX_SEGMENT_RE.test(segment)
}

/**
 * Lowercase 2-10 letter prefix, `_`, then an 8+ character alphanumeric body (`cus_9fA2...`). A lowercase letters-only
 * body is an id only from 16 characters (the random-alphabet length of `route-template.ts`), so snake_case route words
 * (`user_settings`) stay literal.
 */
export function isPrefixedIdSegment(segment: string): boolean {
  return PREFIXED_ID_SEGMENT_RE.test(segment)
}

/** Segment containing a host redaction placeholder (`[redacted]` / `[redacted:<label>]`). */
export function isRedactedPlaceholderSegment(segment: string): boolean {
  return REDACTED_PLACEHOLDER_SEGMENT_RE.test(segment)
}

/** Host-minted capability handle (`cap:<handle>`). */
export function isCapabilityHandleSegment(segment: string): boolean {
  return CAPABILITY_HANDLE_SEGMENT_RE.test(segment)
}
