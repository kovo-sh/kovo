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
import type { MountPrefixEvidence } from '../../../core/url/mount-prefix.ts'
import type { BrowserHandle } from '../../../boundary/browser/port.ts'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import type { Store } from '../../../store.ts'
import type { ServerMountGap } from '../../graph/world-graph-openapi.ts'
import type { SurfaceMapTimeline } from './surface-map-trace.ts'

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
  /** Records each surface-mapping step; it never changes what the step does. */
  timeline: SurfaceMapTimeline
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
 * Phase-0 `transport_dead` origin: every distinct sampled path failed at the transport; `reason` is the minted
 * `transport_error:<name>` code (`Phase0OriginReachability`). Origins that answered HTTP at all are never recorded.
 */
export interface Phase0DeadHostRecord {
  origin: string
  reason: string
  requestsUsed: number
}

/**
 * What passive Phase-0 hands to post-approval active discovery (`runRuntimeDeclaredSpecDiscovery`): the live origins,
 * the static surface size, and the pre-pass requests already spent (the shared request ledger continues from here,
 * under the same ceiling).
 */
export interface Phase0ActiveDiscoveryHandoff {
  /**
   * Tier >= 1: every target origin except the proven negatives (`transport_dead`, `broker_denied`). 401 / 403 / 52x
   * roots and origins left unprobed or half-probed by a request-ceiling / circuit stop are included. Tier 0: empty.
   */
  readonly liveOrigins: readonly string[]
  /**
   * Rows the static surface produced (project specs + repo SDL + repo declared-spec RouteGuardIR) on each target
   * origin. Coverage telemetry only: static rows never suppress an origin's runtime spec probe.
   */
  readonly staticRowsByOrigin: Readonly<Record<string, number>>
  readonly prepassRequestsUsed: number
  /**
   * Same-origin mount-prefix evidence per origin: Phase-0 records the root `GET /` redirect landing paths
   * (`root_redirect`); the planner adds attested persona auth pathnames and live wire paths before active discovery.
   */
  readonly observedPathsByOrigin: Readonly<Record<string, readonly MountPrefixEvidence[]>>
  /** Same-origin `Link: rel="service-desc"` targets of each origin's root `GET /`: declared spec locations, walked first. */
  readonly rootServiceDescPathsByOrigin: Readonly<Record<string, readonly string[]>>
}

export interface Phase0ReconResult {
  skippedDeadHosts: readonly Phase0DeadHostRecord[]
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
  params: Array<{ name: string; location: ParamLocation; isObjectId: boolean }>
  codeLocation: CodeLocation
  /** `regex` marks GraphQL SDL schema operation routes. */
  extraction?: 'regex'
}

/** Whether every declared document was read in full; `partial` says what may be missing (counts and codes only). */
export type DeclaredReadCompleteness =
  | { readonly kind: 'complete' }
  | {
      readonly kind: 'partial'
      /** `$ref`s that resolve to nothing: each may hide a path item, parameter or body. */
      readonly unresolvedRefs: number
      /** Operations whose request body may declare more keys than were read. */
      readonly incompleteBodies: number
      /** Why some declared servers were not fully read. */
      readonly serverMountGaps: readonly ServerMountGap[]
      /** GraphQL SDL files that were found but could not be read. */
      readonly unreadSdlDocuments: number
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
  readonly completeness: DeclaredReadCompleteness
}
