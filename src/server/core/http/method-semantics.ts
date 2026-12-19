/**
 * Canonical HTTP method semantics (RFC 9110 §9.2): ONE truth table for "does this method change state?" and "is this
 * a replay-safe read?" so host layers and kernel oracles stop hand-typing their own `READ_METHODS` / `SAFE_METHODS`
 * copies. Pure, synchronous, zero I/O. Every predicate normalizes case/whitespace once (`canonicalMethod`).
 *
 * Unknown / extension methods (incl. `ALL`, `EVENT`, empty, non-string) are treated as state-changing (fail closed)
 * and are never a read.
 */

/** RFC 9110 safe methods plus the read-only `QUERY` method. */
const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE', 'QUERY'])
/**
 * Replay-safe reads: the safe methods a verifier may treat as a pure readback. `TRACE` (echoes the request) and `QUERY`
 * (request-body read) are deliberately excluded so a readback premise never rests on them.
 */
const REPLAY_SAFE_READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])
/** Bodiless reads: `GET` / `HEAD` only (ambient-credential, publicness, and edge-weight premises). */
const BODILESS_READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD'])

/** Canonical upper-case method token (`''` for a non-string). */
export const canonicalMethod = (method: unknown): string =>
  typeof method === 'string' ? method.trim().toUpperCase() : ''

/** Safe method: read-only by contract (case/whitespace-insensitive). */
export function isSafeMethod(method: unknown): boolean {
  return SAFE_METHODS.has(canonicalMethod(method))
}

/** May change server state: every non-safe method, including unknown / non-string methods (fail closed). */
export function isStateChangingMethod(method: unknown): boolean {
  return !isSafeMethod(method)
}

/** Replay-safe read (`GET` / `HEAD` / `OPTIONS`): the single kernel + host readback method table. */
export function isReplaySafeReadMethod(method: unknown): boolean {
  return REPLAY_SAFE_READ_METHODS.has(canonicalMethod(method))
}

/** Bodiless read (`GET` / `HEAD`). */
export function isBodilessReadMethod(method: unknown): boolean {
  return BODILESS_READ_METHODS.has(canonicalMethod(method))
}
