/**
 * Canonical (non-kernel) HTTP method semantics (RFC 9110 §9.2): one truth table for "does this method change
 * state?" so host layers stop hand-typing their own safe-method sets. Pure, synchronous, zero I/O.
 *
 * Unknown / extension methods (incl. `ALL`, `EVENT`, empty) are treated as state-changing (fail closed).
 */

/** RFC 9110 safe methods plus the read-only `QUERY` method. */
const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE', 'QUERY'])

const normalizeMethod = (method: unknown): string =>
  typeof method === 'string' ? method.trim().toUpperCase() : ''

/** Safe method: read-only by contract (case/whitespace-insensitive). */
export function isSafeMethod(method: unknown): boolean {
  return SAFE_METHODS.has(normalizeMethod(method))
}

/** May change server state: every non-safe method, including unknown / non-string methods (fail closed). */
export function isStateChangingMethod(method: unknown): boolean {
  return !isSafeMethod(method)
}
