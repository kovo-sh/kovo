/**
 * Per-operation route identity for coverage-gap accounting. Declared-surface persists multiplexed operations as
 * `POST /api/graphql#gql:<kind>:<field>` (likewise `#trpc:` / `#next-action:` / `#jsonrpc:`) next to the shared transport
 * row, or as the bare `POST #gql:<kind>:<field>` while no request has shown its transport; the protocol opId is part of
 * the identity, so one transport exchange never marks every operation covered and
 * distinct operations never dedupe into one gap. Exchanges earn an operation identity only from the shared protocol
 * decoder (`decodeProtocolRequest`) over the persisted request, never from the transport path alone.
 */
import { routePatternForPath } from '../../../core/scope/policy.ts'
import type { brokerExchanges } from '../../../storage/schema.ts'
import type { Store } from '../../../store.ts'
import { decodeProtocolRequest } from '../../../protocol/operation-ir.ts'
import {
  protocolOpIdOf,
  splitOperationSuffix,
  withOperationSuffix,
} from '../../../protocol/operation-key.ts'

/** Transport route pattern plus its protocol `#<opId>` suffix (`/graphql#gql:mutation:x`); REST routes stay bare. */
export function operationRoutePattern(route: string): string {
  const split = splitOperationSuffix(route)
  return withOperationSuffix(routePatternForPath(split.path), split.opId)
}

type ExchangeRow = typeof brokerExchanges.$inferSelect

export type ExchangeOperationId =
  | { readonly kind: 'decoded'; readonly opId: string }
  | { readonly kind: 'request_body_unreadable' }

/**
 * Protocol opId the exchange exercised (`''` for REST / an undecodable envelope), decoded from its persisted redacted
 * request body. An unreadable body blob is surfaced (`request_body_unreadable`) so the caller counts it and the
 * exchange covers only its transport row.
 */
export function exchangeOperationId(
  storage: Store,
  runId: string,
  ex: ExchangeRow,
): ExchangeOperationId {
  let body: string | undefined
  if (ex.reqBodyArtifactId) {
    try {
      body = storage.readBlob(ex.reqBodyArtifactId, runId)
    } catch {
      return { kind: 'request_body_unreadable' }
    }
  }
  const decoded = decodeProtocolRequest({
    origin: ex.origin,
    method: ex.method,
    path: ex.pathAndQuery,
    headers: ex.reqHeaders,
    body,
  })
  return { kind: 'decoded', opId: protocolOpIdOf(decoded.opId) }
}
