/**
 * c60-dcb4c49ebf: the ONE three-valued request state-effect reducer for the boundary and oracle planes. A boolean
 * "reads state" served callers of opposite polarities (a read-triggered veto wants `unknown` read as a read, a
 * write-credit wants it read as no read), so every caller now picks its own fail-closed polarity over one verdict:
 *
 * - `read`: a replay-safe read verb (`GET` / `HEAD` / `OPTIONS`) on a recorded target whose URL carries no GraphQL
 *   write, no `?extensions=` persisted document and no repeated `?query=` key whose copies may form a document; or a
 *   verified read-only GraphQL `POST` (every operation a `query`, no conflicting URL carrier).
 * - `write`: an explicit write verb (`PUT` / `PATCH` / `DELETE`, a non-GraphQL `POST`) or an unambiguous GraphQL `POST`
 *   mutation / subscription slot.
 * - `unknown`: everything else. No recorded target (never defaulted to `/`); a read verb whose URL GraphQL carrier is a
 *   write, persisted or repeated (a REST route ignores `?query=` and serves a read, so it is never `write` either); a
 *   `POST` whose body has no single reading, whose GraphQL decode is truncated / overflowed / persisted-only, or whose
 *   read-only body rides beside a conflicting URL carrier; an extension method.
 *
 * Pure, synchronous, zero I/O.
 */
import { canonicalMethod, isReplaySafeReadMethod } from '../core/http/method-semantics.ts'
import { isCrudMutationMethod } from '../core/http/crud-methods.ts'
import { graphqlPostStateEffect } from './graphql-document-ops.ts'
import { decodeProtocolRequest } from './operation-ir.ts'
import type { ProtocolRequestInput, RequestStateEffect } from './operation-types.ts'

export type { RequestStateEffect }

/** The request body as custody read it: its one wire text (`''` = none sent), or no single reading. */
export type RequestBodyReading =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'unread' }

export interface RequestStateEffectInput {
  readonly method: string | null | undefined
  /** The recorded request target; absent or blank is an unobserved target (its URL carriers are unseen). */
  readonly pathAndQuery: string | null | undefined
  readonly headers: Readonly<Record<string, string>> | null | undefined
  readonly body: RequestBodyReading
}

/** Values of one URL query key (`URLSearchParams`, the same query split as `toRequestView`). */
function urlQueryValues(pathAndQuery: string, key: string): string[] {
  const q = pathAndQuery.indexOf('?')
  return q < 0 ? [] : new URLSearchParams(pathAndQuery.slice(q + 1).split('#')[0]).getAll(key)
}

/**
 * A repeated `?query=` copy that may contribute to a GraphQL document. Servers read a repeated key in more ways than
 * any one copy (first-wins, last-wins, an index, or a comma-joined value; GraphQL lexes commas and whitespace as
 * ignored tokens), so copies that each fail to parse may join into an executable document. Every executable definition
 * carries a selection set, which opens with the `{` punctuator, so a reading built only from `{`-free copies executes
 * nothing; a copy carrying a `{` keeps every reading open and the repeat stays `unknown`.
 */
const mayOpenSelectionSet = (copy: string): boolean => copy.includes('{')

/**
 * A read verb is a read unless its URL GraphQL carrier may run something else: a repeated `?query=` key whose copies
 * may form a GraphQL document under some server reading (a repeated plain search term forms none), a decoded non-read
 * GraphQL document, or a `?extensions=` persisted document (the hash may name a mutation).
 */
function readVerbEffect(req: ProtocolRequestInput): RequestStateEffect {
  const queries = urlQueryValues(req.path, 'query')
  if (queries.length > 1 && queries.some(mayOpenSelectionSet)) return 'unknown'
  const decoded = decodeProtocolRequest(req)
  if (decoded.transport !== 'graphql') return 'read'
  if (!decoded.isReadOperation) return 'unknown'
  return urlQueryValues(req.path, 'extensions').length > 0 ? 'unknown' : 'read'
}

export function classifyRequestStateEffect(input: RequestStateEffectInput): RequestStateEffect {
  const target = input.pathAndQuery
  if (typeof target !== 'string' || target.trim() === '') return 'unknown'
  const method = canonicalMethod(input.method)
  const plane = { path: target, ...(input.headers ? { headers: input.headers } : {}) }
  if (isReplaySafeReadMethod(method)) return readVerbEffect({ ...plane, method })
  if (method === 'POST')
    return input.body.kind === 'unread'
      ? 'unknown'
      : graphqlPostStateEffect({ ...plane, body: input.body.text })
  return isCrudMutationMethod(method) ? 'write' : 'unknown'
}
