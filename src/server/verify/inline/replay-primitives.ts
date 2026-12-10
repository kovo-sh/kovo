/**
 * Pure, zero-heuristic live transport / recorded-exchange primitives shared by the host replay & witness choreography.
 * Leaf module: no imports, so type-only consumers (`verify/compiler/trace-witness-*`, `non-authz-*`,
 * `engine/tools/verify-finding-host-claim.ts`) can depend on the wire seam without pulling in
 * `verify-auto-choreograph.ts`.
 */

/** One live HTTP dispatch request routed through the host transport (optionally as a custody principal). */
export interface LiveChoreographTransportRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
  readonly principalId?: string
}

/** Host-recorded response of a live dispatch; `exchangeId` addresses the fact-log entry. */
export interface LiveChoreographTransportResponse {
  readonly status: number
  readonly exchangeId: string
  readonly headers?: Readonly<Record<string, string>>
  readonly bodyText?: string
}

export type LiveChoreographTransport = (
  req: LiveChoreographTransportRequest,
) => Promise<LiveChoreographTransportResponse>

export interface LiveChoreographRoute {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly isMutation?: boolean
  readonly isAuthInfra?: boolean
}

export interface LiveChoreographRecordedExchange {
  readonly exchangeId: string
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string
  readonly responseJson?: unknown
}
