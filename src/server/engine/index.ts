/**
 * The live execution seam contract (`V9Option7ExecutionSeam`) that `buildV9LiveSeam` (`live-adapters.ts`) produces and
 * the coding swarm (`coding-swarm/index.ts`) consumes. Contract types only: callers import implementations from their
 * source modules directly (no barrel re-exports).
 */
import type { ScopedBrowserRuntime } from '../boundary/browser/scoped-browser-grant.ts'
import type { CrossSiteOriginOpener, PersonaCrossOriginReader } from './live-seam-browser.ts'
import type { LabGateway } from '../../domain.ts'
import type { AttemptDisposition } from '../core/coverage/prove-outcome-classifier.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { RequestBroker } from '../boundary/transport/broker.ts'
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import type { CanonicalOrigin } from '../core/ports/floor-and-load.ts'
import type { KovoConcurrencyTopology, RuntimeSourceLead } from '../core/ports/kovo-scan-runtime.ts'
import type { ExternalReportIntake } from '../discovery/external-report-intake.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import type { PersistedProveArtifact } from '../verify/coding-prove/prove-artifact.ts'
import type { Phase0ServedDocument } from './coding-swarm/phase0-served-spec-rows.ts'
import type { PersistHostConfirmedReceipt } from './coding-swarm/seam-host-receipt.ts'
import type { SeedManifest } from './coding-swarm/shared-plane-surface.ts'
import type { OpenapiRouteRow } from './coding-swarm/seam-surface.ts'
import type { ProveOobCustodyPort } from '../verify/coding-prove/prove-host-ports.ts'
import type { LiveRoleDenialLedger } from './live-role-denial-ledger.ts'
import type { NamedSecret } from '../redact.ts'
import type { EngineHttpResponse, Option7RunResult, Option7TurnDriver } from './engine-contracts.ts'
import type { AssetFrontierStoreOptions } from './engine-types.ts'
import type { V9WebSocketTransport } from './live-adapters.ts'
import type { V9EngineHttpRequest } from './live-egress.ts'
import type { Option7TurnRecord } from './live-transcript-writer.ts'
import type { GridPrincipal, GridRoute } from './proxy-grid.ts'
import type { WorkerShellPool } from './worker-shell-pool.ts'
import type { StallCreditedRunTimeHorizon } from './coding-swarm/seam-contracts.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'

/** Structural view of the run's `OriginBudgetBreaker` (the run's breaker is injected, never constructed here). */
export interface SwarmQuarantineView {
  check(origin: string): { readonly quarantined: boolean }
}

export interface V9Option7RunRef {
  readonly id: string
}

export interface V9Option7StorageSeam {
  event(
    runId: string | null,
    kind: string,
    message: string,
    detail?: Record<string, unknown>,
  ): unknown
  run(runId: string): {
    id: string
    approvedPersonaIds: readonly string[]
    goalRevision?: number
    budgetUsd?: number
    spentUsd?: number
    reservedUsd?: number
    budgetRequests?: number
    spentRequests?: number
  }
  recordProofAttempt(runId: string, disposition: AttemptDisposition): void
}

/** The run's live turn driver (failover, provider circuit, KV-prefix guard, metering) + the pool it serves. */
export interface V9SeamLlm {
  readonly turnDriver: Option7TurnDriver
  readonly model: string
  readonly contextWindow: number
}

/**
 * C47-MWPI W1-S5: the run broker's prove-round custody. A proof round holds an exclusive quiesce lease (its explicit
 * hold kind) per origin under `workerId` (its hops carry the token) and round end releases the lease + the round's
 * session jar.
 */
export interface V9ProveRoundBroker {
  /**
   * Barrier worker identity of the seam's prove hops (the session assignment the seam transport sends as); a
   * coding-swarm worker's rounds lease under its worker-scoped `${workerId}::w:<worker>` (`seam-worker-identity.ts`).
   */
  readonly workerId: string
  readonly broker: Pick<
    RequestBroker,
    | 'runtime'
    | 'acquireQuiesceHold'
    | 'releaseQuiesceLease'
    | 'yieldQuiesceLease'
    | 'snapshotQuiesceLease'
    | 'quiesceHoldDeadline'
    | 'renewQuiesceHold'
    | 'releaseRoundSessionJar'
    | 'quiesceTelemetry'
    | 'mintRoundPersonaLogin'
    | 'registerRedeemedTokenDigests'
    | 'bindRedeemedBearer'
    | 'openSessionEndingRound'
    | 'addressesSharedPrincipal'
    | 'verifyRoundSessions'
  >
}

/** The run broker's HTTP egress: every hop carries its seam-stamped `hopCustody` (`createSeamSend`). */
export type V9BrokerHttpTransport = (req: V9EngineHttpRequest) => Promise<EngineHttpResponse>

/** Where the seam's surface checkpoint is read and written. */
export type FrontierStoreBinding =
  | { readonly kind: 'bound'; readonly options: AssetFrontierStoreOptions }
  | { readonly kind: 'unbound'; readonly reason: string }

/** What the target answered one host introspection query with. A cut body is never handed on as a whole one. */
export type HostIntrospectHttpResult =
  | { readonly kind: 'complete'; readonly status: number; readonly text: string }
  | { readonly kind: 'truncated'; readonly status: number }
  | { readonly kind: 'denied'; readonly reason: string }
  | { readonly kind: 'transport_error'; readonly reason: string }

/** Who a host introspection query is sent as. `frozen_persona`: on a copy of the persona's cookies no answer changes. */
export type HostPassiveIntrospectAuth =
  | { readonly kind: 'anonymous' }
  | { readonly kind: 'frozen_persona'; readonly persona: string }

/**
 * The host's own read-only GraphQL introspection send. It is discovery, never evidence: no exchange row, no fact and no
 * route hop is recorded for it.
 */
export type HostPassiveIntrospectBinding =
  | { readonly kind: 'unavailable' }
  | {
      readonly kind: 'bound'
      readonly sendIntrospection: (req: {
        readonly origin: CanonicalOrigin
        readonly concretePath: string
        readonly auth: HostPassiveIntrospectAuth
        readonly query: string
      }) => Promise<HostIntrospectHttpResult>
    }

export interface V9Option7ExecutionSeam {
  readonly storage: V9Option7StorageSeam
  /** The run's ONE clock + timer source (`RunGraph.runtime`). */
  readonly hostRuntime: HostRuntime
  /** Root Agent sub-worker topology (operator `workerConcurrencyOverride` -> `explicitOverride`); absent => scaled. */
  readonly concurrencyTopology?: KovoConcurrencyTopology
  /** Prove-round quiesce lease + session-jar custody on the run broker (absent => counted, per-hop leases only). */
  readonly v9ProveRoundBroker?: V9ProveRoundBroker | null
  /** The run's live LLM port: its ONE turn driver + the tactical pool's model and effective context window. */
  readonly v9Llm?: V9SeamLlm | null
  readonly v9Transport?: V9BrokerHttpTransport | null
  readonly v9WebSocketTransport?: V9WebSocketTransport | null
  /** The run's real broker-proxied `ScopedBrowser`, grant-bound to the approved origins (`bindScopedBrowserGrant`). */
  readonly browser: ScopedBrowserRuntime | null
  /** The same run browser's persona-scoped Mode 2 cross-site CORS read (`bindLiveSeamCrossOriginRead`). */
  readonly v9CrossOriginRead: PersonaCrossOriginReader | null
  /** The same run browser's Mode 2 virtual cross-site origin opener (`bindLiveSeamCrossSiteOrigin`). */
  readonly v9CrossSiteOrigin: CrossSiteOriginOpener | null
  /** The host's introspection send to a path that answered as GraphQL. */
  readonly hostPassiveIntrospect: HostPassiveIntrospectBinding
  readonly wireCatalog?: WireTemplateCatalog | null
  /** The run's durable `frontier_items` store, or why this seam has none (its ledger then lives in memory only). */
  readonly frontierStore: FrontierStoreBinding
  /** The run's seam event sink; `null` = this seam publishes no seam events. */
  readonly onEvent:
    | ((kind: string, message: string, detail: Record<string, unknown>) => void)
    | null
  /** The run's readable source checkout: no run starts without one. */
  readonly v9RepoDir: string
  readonly routes?: readonly GridRoute[]
  readonly allowedOrigins?: readonly string[]
  readonly principals?: readonly GridPrincipal[]
  readonly swarmRuntime?: {
    readonly factLog?: HostFactLog | null
    /** The run's pure `shell_exec` worker pool (`/repos` + sticky `/kovo-scratch` / `/kovo-shared`; no `/kovo-rpc`). */
    readonly workerShellPool?: WorkerShellPool | null
    /** The run's persistent `/kovo-scratch` root (`<dataDir>/scratch/<runId>`), read by the operator run-file viewer. */
    readonly runScratchDir?: string | null
    /** The run's stamped operator `--report` intake (`readExternalReportIntake`); absent/null => no report (arena cells). */
    readonly externalReport?: ExternalReportIntake | null
    /** The run's stamped `--seed-manifest` (`readSeedManifestIntake`); absent/null => unseeded (arena cells). */
    readonly seedManifest?: SeedManifest | null
    /** The project's stored OpenAPI references (`projectSpecOpenapiRowsOf`) + Phase-0 served specs; absent => none. */
    readonly runtimeSpecRows?: readonly OpenapiRouteRow[]
    /** The target's Phase-0 served specs among those rows (body digest, mount); absent => none. */
    readonly phase0SpecDocuments?: readonly Phase0ServedDocument[]
    /** Where the project's lab keeps its data (`projectLabDataStores`), read once per run; absent => none known. */
    readonly labDataStores?: readonly string[]
    /** The gateway of the project's lab (`projectLabGateway`), read once per run; absent => none. */
    readonly labGateway?: LabGateway
    /** What the services Kovo runs in the lab mean for the run (`projectLabNotes`), read once per run; absent => none. */
    readonly labNotes?: readonly string[]
    /** The project's own addresses that this run does not cover (`uncoveredOriginsOf`); absent => none known. */
    readonly uncoveredOrigins?: readonly string[]
    /** The run's stamped dev-only `--focus-endpoint` specs (`readFocusEndpointsIntake`); absent/empty => unfocused. */
    readonly focusEndpoints?: readonly string[]
    readonly closeWorkerShellPool?: () => Promise<void>
    readonly hostBreaker?: SwarmQuarantineView | null
    readonly personas?: ReadonlyMap<string, ResolvedPersona>
    /** The run's live same-tenant role-denial ledger (fed by broker egress): RBAC premise witnesses. */
    readonly liveRoleDenialLedger?: LiveRoleDenialLedger | null
    /** Persist one worker source lead (`kovo-board lead` / child final reply) to `board_messages`, secrets scrubbed. */
    readonly persistSwarmLead: (lead: RuntimeSourceLead) => void
    /** Store a host-confirmed proof script as its finding's Gate-6 retest artifact (`finding_prove_artifacts`). */
    readonly persistProveArtifact?:
      | ((findingId: string, artifact: PersistedProveArtifact) => void)
      | null
    /** Persist a prove-host 2-round receipt no `verify_finding` oracle re-settles (`file_boundary`, `auth_state_machine`). */
    readonly persistHostConfirmedReceipt?: PersistHostConfirmedReceipt | null
    /** The repositories (`owner/repo`) under `v9RepoDir`; absent/empty => a finding names no place in the source. */
    readonly mountedRepos?: readonly string[]
    /** The run's canary broker as the coding prove host's OOB custody (`bindBrokerOobCustody`). */
    readonly oobCustody?: ProveOobCustodyPort | null
  }
  /** A plain run deadline, read only by a seam that binds no `horizon`; `null` = none declared. */
  readonly deadlineMs: number | null
  /**
   * The live run's ONE stall-credited horizon (`buildV9LiveSeam`): when bound it IS the run's deadline + signal (its
   * `deadlineMs` is a live read), so the engine's stop gate and Root runway honor credited provider stalls.
   */
  readonly horizon?: StallCreditedRunTimeHorizon
  /** The run's cancellation signal; `null` = this seam is never cancelled. */
  readonly signal: AbortSignal | null
  /** Receives every committed assistant turn; `null` = no live turn counter. */
  readonly onTurn: ((record: Option7TurnRecord) => void) | null
  readonly transcript?: {
    readonly directory: string
    readonly sessionId: string
    readonly secrets?: readonly NamedSecret[]
  } | null
  /** The run's live metered totals: the engine's spend / elapsed facts and the terminal event read them. */
  readonly getMetrics: () => {
    readonly probesSent: number
    readonly costUsd: number
    readonly tokens: number
    readonly confirmedPersisted: number
    readonly elapsedMs: number
    readonly terminationReason: string
  }
  /** Run settlement callbacks; `null` = nothing settles behind this seam (the terminal event is still recorded). */
  readonly onComplete: ((result: Option7RunResult) => void) | null
  readonly onError: ((err: unknown) => void) | null
}
