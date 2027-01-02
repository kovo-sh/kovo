/**
 * Wire attestation that a recorded request carrying a GraphQL query document was executed by a GraphQL endpoint as that
 * query: {@link attestedGraphqlExecution} over the recorded exchange, every operation of it a `query` that read a field of the
 * app's own (`{ __typename }` alone reads none).
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { attestedGraphqlExecution } from '../../protocol/graphql-execution-attestation.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** True iff the fact's recorded response attests GraphQL execution of every query slot of its request. */
export function isWireAttestedGraphqlRead(
  fact: Pick<
    HostExchangeFact,
    'origin' | 'method' | 'pathAndQuery' | 'requestHeaders' | 'rawRequestBody' | 'rawResponseBody'
  >,
): boolean {
  // systemic-7f3a7c1298: an unrecorded request header plane never attests a GraphQL read.
  if (fact.rawResponseBody === null || fact.requestHeaders === null) return false
  const executed = attestedGraphqlExecution(
    {
      origin: fact.origin,
      method: fact.method,
      path: fact.pathAndQuery,
      headers: fact.requestHeaders,
      ...(fact.rawRequestBody !== null ? { body: fact.rawRequestBody } : {}),
    },
    fact.rawResponseBody,
  )
  return executed !== null && executed.every(s => s.type === 'query' && s.rootSelections.length > 0)
}

/** {@link isWireAttestedGraphqlRead} over a round's own recorded exchange. */
export const isAttestedGraphqlReadExchange = (ex: RecordedProveExchange): boolean =>
  isWireAttestedGraphqlRead({
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    requestHeaders: ex.requestHeaders,
    rawRequestBody: ex.requestBody ?? null,
    rawResponseBody: ex.responseBody,
  })

/**
 * Non-mutating hop: a replay-safe verb, or a `POST` the host Operation IR stamp decodes as GraphQL whose every
 * executed operation is a `query` AND whose recorded response attests the GraphQL protocol
 * ({@link isWireAttestedGraphqlRead}): the body shape alone never qualifies (c60: a REST `POST` carrying a
 * `query { ... }` string is a write). Fails closed: an unparseable body, a mutation / subscription, an unselected
 * multi-operation document, a mixed or overflowing batch, an unrecorded or non-GraphQL response, or any
 * non-GraphQL `POST` stays mutating.
 */
export function isNonMutatingHop(f: NonMutatingHopFact): boolean {
  const op = f.operation
  if (op.safeRead) return true
  return (
    f.method.toUpperCase() === 'POST' &&
    op.transport === 'graphql' &&
    op.isReadOperation &&
    isWireAttestedGraphqlRead(f)
  )
}

type NonMutatingHopFact = Pick<
  HostExchangeFact,
  | 'origin'
  | 'method'
  | 'pathAndQuery'
  | 'requestHeaders'
  | 'rawRequestBody'
  | 'rawResponseBody'
  | 'operation'
>
