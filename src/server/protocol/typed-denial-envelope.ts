/**
 * Gen10-W2 (R3-05): the `2xx` typed authorization-denial envelope of ONE GraphQL operation or ONE tRPC procedure, read
 * as evidence: a cross-transport protocol reader over the `codecs/rest.ts` structured error-object classifier.
 *
 * A `200` is a clean typed denial only when the protocol envelope itself refuses and nothing survived:
 *   - GraphQL: top-level members are only `data` / `errors` / `extensions`, `errors` is a non-empty array, and `data`
 *     is `null` or absent (never `{}` or `{ field: null }`: partial surviving data reads `partial_data`);
 *   - tRPC: the single-procedure body is exactly `{ error }` (any `result` beside it reads `partial_data`);
 *   - JSON-RPC 2.0: the single-call reply is exactly `{ jsonrpc: "2.0", id?, error }` whose `error` is a record with an
 *     integer authorization code (`-32003` forbidden, `-32001` unauthenticated); a `result` beside it reads
 *     `partial_data`; `error: false` / `null`, validation or parse codes (`-32600` / `-32602` / `-32700`) and any other
 *     code or member stay `untyped`;
 *   - EVERY error object carries a structured code / status slot ({@link classifyErrorObject} basis `code`) that folds
 *     `denied`; one message-phrased, unknown, not-found or invalid error leaves the envelope `untyped`.
 * Batches, other transports and any other member fail closed as `untyped`. Pure, synchronous, zero I/O.
 */
import type { AuthDenialKind } from '../core/http/next-flight.ts'
import type { ProtocolTransport } from './operation-types.ts'
import { classifyErrorObject, denialKindOfReason, isRecord } from './codecs/rest.ts'
import { numericRpcDenial } from './codecs/trpc.ts'

export type TypedDenialEnvelope =
  | { readonly kind: 'clean_denial'; readonly denial: AuthDenialKind }
  | { readonly kind: 'partial_data' }
  | { readonly kind: 'untyped' }

const UNTYPED: TypedDenialEnvelope = Object.freeze({ kind: 'untyped' })
const PARTIAL: TypedDenialEnvelope = Object.freeze({ kind: 'partial_data' })

// @syntactic-regex: wire-grammar GraphQL spec §7.1 — GraphQL-over-HTTP response member names, not a semantic wordlist
const GRAPHQL_MEMBERS: ReadonlySet<string> = new Set(['data', 'errors', 'extensions'])
// @syntactic-regex: wire-grammar JSON-RPC 2.0 §5 — response object member names, not a semantic wordlist
const JSONRPC_MEMBERS: ReadonlySet<string> = new Set(['jsonrpc', 'id', 'error'])

/** Every error is a structured-code denial; `unauthenticated` wins over `forbidden` (a dead session never refuses). */
function typedDenialOf(errors: readonly unknown[]): TypedDenialEnvelope {
  if (errors.length === 0) return UNTYPED
  let denial: AuthDenialKind = 'forbidden'
  for (const err of errors) {
    const hit = classifyErrorObject(err)
    if (!hit || hit.basis !== 'code' || hit.outcome !== 'denied') return UNTYPED
    if (denialKindOfReason(hit.reason) === 'unauthenticated') denial = 'unauthenticated'
  }
  return Object.freeze({ kind: 'clean_denial', denial })
}

/** Classify one decoded `2xx` response body of a single GraphQL operation / tRPC procedure / JSON-RPC call. */
export function classifyTypedDenialEnvelope(
  transport: ProtocolTransport,
  json: unknown,
): TypedDenialEnvelope {
  if (!isRecord(json)) return UNTYPED
  const keys = Object.keys(json)
  if (transport === 'graphql') {
    if (!keys.every(k => GRAPHQL_MEMBERS.has(k)) || !Array.isArray(json.errors)) return UNTYPED
    if (json.data !== undefined && json.data !== null) return PARTIAL
    return typedDenialOf(json.errors)
  }
  if (transport === 'trpc') {
    if (!keys.includes('error')) return UNTYPED
    if (keys.includes('result')) return PARTIAL
    return keys.length === 1 && isRecord(json.error) ? typedDenialOf([json.error]) : UNTYPED
  }
  if (transport === 'jsonrpc') {
    if (keys.includes('result')) return PARTIAL
    if (json.jsonrpc !== '2.0' || !keys.every(k => JSONRPC_MEMBERS.has(k))) return UNTYPED
    const denial = isRecord(json.error) ? numericRpcDenial(json.error.code) : null
    return denial === null ? UNTYPED : Object.freeze({ kind: 'clean_denial', denial })
  }
  return UNTYPED
}
