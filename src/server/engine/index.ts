/**
 * The live execution seam contract (`V9Option7ExecutionSeam`) that `buildV9LiveSeam` (`live-adapters.ts`) produces and
 * the coding swarm (`coding-swarm/index.ts`) consumes. Contract types only: callers import implementations from their
 * source modules directly (no barrel re-exports).
 */
import type { Phase2AbortSignal } from '../core/lifecycle/phase-signals.ts'
import type { ScopedBrowserRuntime } from '../boundary/browser/scoped-browser-grant.ts'
import type { CrossSiteOriginOpener, PersonaCrossOriginReader } from './live-seam-browser.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { RequestBroker } from '../boundary/transport/broker.ts'
import type { HostRuntime } from '../core/fx/host-runtime.ts'
import type { KovoConcurrencyTopology, RuntimeSourceLead } from '../core/ports/kovo-scan-runtime.ts'
import type { PostWorkerAdjudicator } from '../core/ports/post-worker-adjudicator.ts'
import type { ExternalReportIntake } from '../discovery/external-report-intake.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import type { PersistedProveArtifact } from '../verify/coding-prove/prove-artifact.ts'
import type { PersistHostConfirmedReceipt } from './coding-swarm/seam-host-receipt.ts'
import type { SeedManifest } from './coding-swarm/shared-plane-surface.ts'
import type { OpenapiRouteRow } from './coding-swarm/seam-surface.ts'
import type { ProveOobCustodyPort } from '../verify/coding-prove/prove-host-ports.ts'
import type { LiveRoleDenialLedger } from './live-role-denial-ledger.ts'
import type { NamedSecret } from '../redact.ts'
import type { EngineHttpResponse, Option7RunResult, Option7TurnDriver } from './engine-contracts.ts'
import type { AssetFrontierStoreOptions } from './engine-types.ts'
import type { V9WebSocketTransport } from './live-adapters.ts'
import type { RunDeadline, V9EngineHttpRequest } from './live-egress.ts'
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
    budgetRequests?: number
    spentRequests?: number
  }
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
    | 'releaseRoundSessionJar'
    | 'quiesceTelemetry'
    | 'mintRoundPersonaLogin'
    | 'registerRedeemedTokenDigests'
    | 'openSessionEndingRound'
    | 'addressesSharedPrincipal'
  >
}

/** The run broker's HTTP egress: every hop carries its seam-stamped `hopCustody` (`createSeamSend`). */
export type V9BrokerHttpTransport = (req: V9EngineHttpRequest) => Promise<EngineHttpResponse>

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
  /**
   * Opens the post-worker adjudicator's OWN egress over the run broker: a fresh run-limit
   * context bound to the Tier 2 pass `deadline` and review `signal`, never Phase 1's latched `timed_out`, aborted
   * run signal or `running`-only read scope (same budget, breaker and fact log: `live-adjudicator-egress.ts`).
   */
  readonly v9AdjudicatorTransportOf: (
    deadline: RunDeadline,
    signal: Phase2AbortSignal,
  ) => V9BrokerHttpTransport
  readonly v9WebSocketTransport?: V9WebSocketTransport | null
  /** The run's real broker-proxied `ScopedBrowser`, grant-bound to the approved origins (`bindScopedBrowserGrant`). */
  readonly browser: ScopedBrowserRuntime | null
  /** The same run browser's persona-scoped Mode 2 cross-site CORS read (`bindLiveSeamCrossOriginRead`). */
  readonly v9CrossOriginRead: PersonaCrossOriginReader | null
  /** The same run browser's Mode 2 virtual cross-site origin opener (`bindLiveSeamCrossSiteOrigin`). */
  readonly v9CrossSiteOrigin: CrossSiteOriginOpener | null
  readonly wireCatalog?: WireTemplateCatalog | null
  readonly frontierStore?: AssetFrontierStoreOptions
  readonly onEvent?: (kind: string, message: string, detail: Record<string, unknown>) => void
  readonly v9RepoDir?: string | null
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
    /** Body digests of the Phase-0 served specs of the target among those rows; absent => none. */
    readonly phase0SpecDigests?: readonly string[]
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
    /** The run's canary broker as the coding prove host's OOB custody (`bindBrokerOobCustody`). */
    readonly oobCustody?: ProveOobCustodyPort | null
  }
  readonly deadlineMs?: number
  /**
   * The live run's ONE stall-credited horizon (`buildV9LiveSeam`): when bound it IS the run's deadline + signal (its
   * `deadlineMs` is a live read), so the engine's stop gate and Root runway honor credited provider stalls.
   */
  readonly horizon?: StallCreditedRunTimeHorizon
  readonly budgetUsd?: number
  readonly signal?: AbortSignal
  readonly onTurn?: (record: Option7TurnRecord) => void
  readonly transcript?: {
    readonly directory: string
    readonly sessionId: string
    readonly secrets?: readonly NamedSecret[]
  } | null
  readonly getMetrics?: () => {
    readonly probesSent: number
    readonly costUsd: number
    readonly tokens: number
    readonly confirmedPersisted: number
    readonly elapsedMs: number
    readonly terminationReason: string
  }
  /** `adjudicator`: the read-only live broker past `engine.run`; the receiver owns (and disposes) it from here on. */
  readonly onComplete?: (result: Option7RunResult, adjudicator: PostWorkerAdjudicator) => void
  readonly onError?: (err: unknown) => void
}
