/**
 * Single authoritative security & safety predicate module (`R3-10`).
 *
 * Holds `constantTimeStringEqual` (timing-safe secret/token comparison). Repo secret-path custody (`H-39`) lives in
 * `core/fs/secret-workspace-path.ts`, the only list of secret file and directory names.
 */
import { timingSafeEqual } from 'node:crypto'

/**
 * Constant-time UTF-8 string comparison backed by `node:crypto.timingSafeEqual`.
 * Fails closed on non-string inputs and performs a dummy comparison on length mismatch.
 */
export function constantTimeStringEqual(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') return false
  const bufA = Buffer.from(a, 'utf8')
  const bufB = Buffer.from(b, 'utf8')
  if (bufA.length !== bufB.length) {
    timingSafeEqual(bufA, bufA)
    return false
  }
  return timingSafeEqual(bufA, bufB)
}
