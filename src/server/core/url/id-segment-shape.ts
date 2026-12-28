/**
 * Canonical concrete-ID path-segment shape predicates shared by the route-template normalizer
 * (`route-template.ts`), the finding-fingerprint endpoint template (`dedup/finding-fingerprint.ts`),
 * and the scope route pattern (`scope/policy-origins.ts`). Pure leaf module with zero `src/server/*`
 * imports. Each predicate reads one already-decoded path segment; normalizer-specific shapes
 * (opaque-token variants, prefixed-hex/ULID folding) stay with the normalizer that owns them.
 */

const UUID_SEGMENT_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const NUMERIC_SEGMENT_RE = /^\d+$/
const ORDINAL_SEGMENT_RE = /^(?:[a-z]+[-_]?)?\d+$/i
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

/** A counter, bare or behind one run of letters (`7048323`, `inv_42`, `ORD-1042`): it names a row and holds no secret. */
export function isOrdinalSegment(segment: string): boolean {
  return ORDINAL_SEGMENT_RE.test(segment)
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
