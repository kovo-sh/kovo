/**
 * Request-shape primitives shared by the differential arm shapers (`differential-arg-shaping.ts`,
 * `boolean-diff-placeholder-shaping.ts`):
 *   - an object-valued `query` / `params` on a GET / HEAD arm is that request's URL query, never a JSON body;
 *   - a GraphQL document arm `{ query: string, variables?, operationName? }` is a JSON body on POST and the URL
 *     query object on an explicit GET / HEAD (`variables` JSON-encoded by the shared encoder), never dropped.
 * Shaping only normalizes call shape; every kernel check still runs unchanged on the shaped arms.
 */
import { REQUEST_BODY_CARRIERS } from '../../protocol/request-body-encoder.ts'
import { asRecord } from '../../verify-claims.ts'

const BODY_KEYS: readonly string[] = Object.freeze([
  ...REQUEST_BODY_CARRIERS,
  'jsonBody',
  'textBody',
])
/** Top-level fields of a GraphQL-over-HTTP request document. */
export const GRAPHQL_DOCUMENT_KEYS: readonly string[] = Object.freeze([
  'query',
  'variables',
  'operationName',
])

/** GET / HEAD (the arm normalizer's default when no method is named). */
export function isGetLikeMethod(method: unknown): boolean {
  const m = typeof method === 'string' && method.trim() ? method.trim().toUpperCase() : 'GET'
  return m === 'GET' || m === 'HEAD'
}

/** Object-valued `query` (or its `params` alias): the arm names URL query params rather than a body. */
export const hasQueryObject = (rec: Record<string, unknown>): boolean =>
  asRecord(rec.query) !== null || (rec.query === undefined && asRecord(rec.params) !== null)

/**
 * Body-less request arm carrying a GraphQL document string -> `{ ...rest, json: { query, variables?, ... } }`.
 * A method-less document becomes POST (GraphQL-over-HTTP JSON transport); an explicit GET / HEAD carries the same
 * document as its URL `query` object (GraphQL-over-HTTP GET), so `query` / `variables` / `operationName` all reach
 * the wire.
 */
export function wrapGraphqlDocumentArm(rec: Record<string, unknown>): Record<string, unknown> {
  if (typeof rec.query !== 'string' || BODY_KEYS.some(k => rec[k] !== undefined)) return rec
  const hasMethod = typeof rec.method === 'string' && rec.method.trim().length > 0
  const document: Record<string, unknown> = {}
  const rest: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(rec)) {
    if (GRAPHQL_DOCUMENT_KEYS.includes(k)) document[k] = v
    else rest[k] = v
  }
  if (hasMethod && isGetLikeMethod(rec.method)) return { ...rest, query: document }
  return { ...rest, ...(hasMethod ? {} : { method: 'POST' }), json: document }
}
