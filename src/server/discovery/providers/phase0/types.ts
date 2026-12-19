/**
 * Phase-0 contracts: one raw root fetch + origin reachability per origin (legacy dead-host / edge-wall quarantine facts
 * until W1-S3), declared spec ingestion, and the discovery SPI tail. No crawler state, no heuristic harvest results.
 */
import type { CapabilityTier, CodeLocation, ParamLocation } from '../../../../domain.ts'
import type {
  BrokerExchangeResult,
  Grant,
  RequestBroker,
} from '../../../boundary/transport/broker.ts'
import type { BrowserHandle } from '../../../boundary/browser/port.ts'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import type { Store } from '../../../store.ts'

export interface Phase0ReconParams {
  storage: Store
  runId: string
  scopeRevision: number
  /** Capability tier; Tier 0 sends zero live requests. */
  tier: CapabilityTier
  /** Target origins in priority order (persona-allowlisted first). */
  origins: readonly string[]
  /** Operator request budget (`runs.budget_requests`); `<= 0` means unlimited. */
  budgetRequests: number
  reposDir: string | undefined
  /** Persona handles (lowest privilege first), forwarded to the discovery SPI. */
  personas: readonly string[]
  broker: RequestBroker
  /** Leased run browser forwarded to the discovery SPI (`null` when the tier/host has none). */
  browser: BrowserHandle | null
  grant: Grant
  signal: AbortSignal
  assignmentId: string
  /** Receives every Phase-0 broker exchange (persistence + wire catalog); returns the saved exchange id. */
  onExchange: (ex: BrokerExchangeResult) => string
  staticSnapshot?: StaticWorkspaceSnapshot
  requestTimeoutMs?: number
}

/** A finite physical ceiling that bounded Phase-0 work (reported in `phase0.truncation`, never silent). */
export interface Phase0TruncationRecord {
  category: string
  cap: number
  observed: number
  dropped: number
  origin?: string
}

/**
 * Legacy planner dead host: every liveness sample failed at the transport (`transport_error:<name>`, the only
 * host-acted `transport_dead` code) or answered an origin-down status (`origin_down_http_<status>`, a reachable origin
 * kept for the out-of-lease quarantine until W1-S3).
 */
export interface Phase0DeadHostRecord {
  origin: string
  reason: string
  requestsUsed: number
}

/**
 * Legacy vendor-neutral edge wall (W1-S3 retires it with the planner quarantine): every distinct sampled path answered
 * with the identical status AND either the identical body digest (401 / 403 / 407) or the identical foreign final
 * origin. The origin is still `reachable`: the host never acts on this guess beyond the legacy quarantine.
 */
export interface EdgeProtectedOriginRecord {
  origin: string
  reason: string
  status: number
  requestsUsed: number
}

/**
 * What passive Phase-0 hands to post-approval active discovery (`runRuntimeDeclaredSpecDiscovery`): the origins its
 * root probe found `reachable` (every origin not `transport_dead`, 401 / 403 / 52x roots included), the static surface size, and the pre-pass requests it already spent (the shared
 * request ledger continues from here, under the same ceiling).
 */
export interface Phase0ActiveDiscoveryHandoff {
  readonly liveOrigins: readonly string[]
  /**
   * Rows the static surface produced (project specs + repo SDL + repo declared-spec RouteGuardIR) on each target
   * origin. The runtime spec probe is gated per live origin on this count, never on a run-global total.
   */
  readonly staticRowsByOrigin: Readonly<Record<string, number>>
  readonly prepassRequestsUsed: number
}

export interface Phase0ReconResult {
  skippedDeadHosts: readonly Phase0DeadHostRecord[]
  edgeProtectedOrigins: readonly EdgeProtectedOriginRecord[]
  activeDiscovery: Phase0ActiveDiscoveryHandoff
}

/** GraphQL SDL operation route declared by a mounted repository document. */
export interface StaticExtractedRoute {
  method: string
  pathTemplate: string
  framework: string
  authRequirement: string | null
  ownershipGuard: string | null
  sinkKinds: string[]
  riskScore: number
  params: Array<{ name: string; location: ParamLocation; isObjectId: boolean }>
  codeLocation: CodeLocation
  /** `regex` marks GraphQL SDL schema operation routes. */
  extraction?: 'regex'
}

/** Value-free counts of one declared-spec ingestion pass (project specs + repo GraphQL SDL). */
export type DeclaredSurfaceSummary = {
  specs: number
  /** Specs that were not a parseable OpenAPI / Swagger document (reported, never silently skipped). */
  unparsedSpecs: number
  endpoints: number
  params: number
  sdlRoutes: number
  /** Declared-document (OpenAPI / Swagger reference) rows keyed by origin; repo SDL routes count in `sdlRoutes` only. */
  endpointsByOrigin: Record<string, number>
}
