/**
 * Shared CRUD mutation-method leaf: the closed set of standard write verbs (`POST` / `PUT` / `PATCH` / `DELETE`) that
 * host layers hand-copy as `MUTATING_METHODS`, plus a strict-safe read predicate. Pure, synchronous, zero I/O; case and
 * whitespace are normalized once via `canonicalMethod`. Safe-method semantics stay owned by `method-semantics.ts`.
 */
import { canonicalMethod, isReplaySafeReadMethod } from './method-semantics.ts'

/** Standard CRUD write verbs (RFC 9110 §9.3). Extension / unknown methods are NOT members. */
// @syntactic-regex: RFC 9110 method tokens (wire syntax), not a semantic wordlist
export const CRUD_MUTATION_METHODS: ReadonlySet<string> = new Set([
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
])

/** True for a standard CRUD write verb (case/whitespace-insensitive); `false` for empty, non-string, or extension methods. */
export function isCrudMutationMethod(method: unknown): boolean {
  return CRUD_MUTATION_METHODS.has(canonicalMethod(method))
}

/**
 * Strict-safe read: the replay-safe reads (`GET` / `HEAD` / `OPTIONS`) only. `QUERY` (request-body read) and `TRACE`
 * (request echo) are safe by RFC but never strict-safe, so no premise rests on them.
 */
export function isStrictSafeMethod(method: unknown): boolean {
  return isReplaySafeReadMethod(method)
}
