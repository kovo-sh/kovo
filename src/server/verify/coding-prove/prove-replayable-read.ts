/** Which recorded reads the host may re-send without a side effect (`layer: verify`, pure). */
import { canonicalMethod, isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import { operationIsBatch } from '../../protocol/operation-calls.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'

/** A recorded request the replay planner reads . */
export interface ReplayableRequest {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestHeaders?: RecordedRequestExchange['requestHeaders'] | undefined
  readonly requestBody?: RecordedRequestExchange['requestBody'] | undefined
  readonly requestJson?: unknown
}

export type ReplayableRead =
  | { readonly kind: 'replayable'; readonly body: string | null }
  | { readonly kind: 'not_replayable'; readonly reason: 'body_unrecorded' | 'not_read' }

/**
 * Whether `m` may be re-sent without a side effect: a body-less GET / HEAD, or a request whose protocol codec decodes a
 * non-batch READ operation from its verbatim body (a GraphQL `query`, never a `mutation`). A body recorded only as
 * parsed JSON is unrecorded (re-serializing it is lossy): fail closed. A REST body-bearing request is never a read.
 */
export function replayableReadOf(m: ReplayableRequest): ReplayableRead {
  // Wire bytes first; a body recorded only as its parsed (last-wins) fold is never replayed.
  const raw = m.requestBody ?? m.requestJson
  if (m.requestBody === undefined && raw !== undefined)
    return { kind: 'not_replayable', reason: 'body_unrecorded' }
  const body = m.requestBody === undefined || m.requestBody === '' ? null : m.requestBody
  const method = canonicalMethod(m.method)
  if (body === null && isBodilessReadMethod(method)) return { kind: 'replayable', body }
  if (body === null) return { kind: 'not_replayable', reason: 'not_read' }
  const decoded = decodeProtocolRequest({
    origin: m.origin,
    method,
    path: m.pathAndQuery,
    headers: m.requestHeaders,
    body,
  })
  return decoded.transport !== 'rest' && decoded.isReadOperation && !operationIsBatch(decoded)
    ? { kind: 'replayable', body }
    : { kind: 'not_replayable', reason: 'not_read' }
}
