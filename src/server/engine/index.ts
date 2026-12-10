/**
 * The live execution seam contract (`V9Option7ExecutionSeam`) that `buildV9LiveSeam` (`live-adapters.ts`) produces and
 * the coding swarm (`coding-swarm/index.ts`) consumes. Contract types only: callers import implementations from their
 * source modules directly (no barrel re-exports).
 */
import type { ScopedBrowserRuntime } from '../boundary/browser/scoped-browser-grant.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { CredentialProvenanceStore } from '../core/auth/credential-provenance.ts'
import type { RequestBroker } from '../boundary/transport/broker.ts'
import type { KovoConcurrencyTopology } from '../core/ports/kovo-scan-runtime.ts'
import type { CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import type { DataAccessObligation, GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import type { PersistedProveArtifact } from '../verify/coding-prove/prove-artifact.ts'
import type { PersistHostConfirmedReceipt } from './coding-swarm/seam-host-receipt.ts'
import type { ProveOobCustodyPort } from '../verify/coding-prove/prove-host-ports.ts'
import type { LeadRejectionTap } from '../verify/leads/rejection-tap.ts'
import type { LiveRoleDenialLedger } from './live-role-denial-ledger.ts'
import type { NamedSecret } from '../redact.ts'
import type { ResourceSampleRow } from '../resource-harvest.ts'
import type { IntraTenantRolePremise } from '../verify/inline/live-tenancy-verifier.ts'
import type {
  Option7FactRecord,
  Option7HttpTransport,
  Option7PreSwarmHandoff,
  Option7RaceTransport,
  Option7RunResult,
  Option7TurnDriver,
  PreSwarmHandle,
} from './engine-contracts.ts'
import type { AssetFrontierStoreOptions, CodeAuditHypothesis } from './engine-types.ts'
import type { V9WebSocketTransport } from './live-adapters.ts'
import type { Option7TurnRecord } from './live-transcript-writer.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridPrincipal, GridRoute, PrincipalScopePolicy } from './proxy-grid.ts'
import type { WorkerShellPool } from './worker-shell-pool.ts'
import type { SwarmQuarantineView } from './swarm-wind-down.ts'
import type { VerifyFindingArgs, VerifyFindingOutcome } from './tools/verify-finding.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'

export interface V9Option7RunRef {
  readonly id: string
}

export interface V9Option7StorageSeam {
  event(runId: string | null, kind: string, message: string, detail?: Record<string, unknown>): unknown
  listEndpoints(runId: string, filter?: { limit?: number }): ReadonlyArray<{ origin: string; method: string; pathTemplate: string }>
  run(runId: string): {
    id: string
    approvedPersonaIds: readonly string[]
    goalRevision?: number
    budgetUsd?: number
    spentUsd?: number
    budgetRequests?: number
    spentRequests?: number
  }
  listFacts?(runId: string, filter?: { includeTainted?: boolean; kind?: string; limit?: number }): ReadonlyArray<{
    id: string
    kind: string
    origin?: string | null
    summary: string
    data?: Record<string, unknown> | null
    tainted?: boolean
  }>
  listChainSteps?(runId: string, goalRevision?: number): ReadonlyArray<{
    id: string
    title: string
    hypothesis: string
    priority?: number
    category?: string | null
    sourceOrigins?: readonly string[] | null
    status?: string
    dependsOnFactIds?: readonly string[] | null
  }>
  listResourceSamples?(runId: string): ReadonlyArray<ResourceSampleRow>
}

/** The run's live turn driver (failover, provider circuit, KV-prefix guard, metering) + the pool it serves. */
export interface V9SeamLlm {
  readonly turnDriver: Option7TurnDriver
  readonly model: string
  readonly contextWindow: number
}

/**
 * C47-MWPI W1-S5: the run broker's prove-round custody. A proof round holds an `EXCLUSIVE_PROVE` quiesce lease per
 * origin under `workerId` (its hops carry the token) and round end releases the lease + the round's session jar.
 */
export interface V9ProveRoundBroker {
  /** Barrier worker identity of the seam's prove hops (the session assignment the seam transport sends as). */
  readonly workerId: string
  readonly broker: Pick<
    RequestBroker,
    'acquireQuiesceLease' | 'releaseQuiesceLease' | 'releaseRoundSessionJar'
  >
}

export interface V9Option7ExecutionSeam {
  readonly storage: V9Option7StorageSeam
  /** Root Agent sub-worker topology (operator `workerConcurrencyOverride` -> `explicitOverride`); absent => scaled. */
  readonly concurrencyTopology?: KovoConcurrencyTopology
  /** Prove-round quiesce lease + session-jar custody on the run broker (absent => counted, per-hop leases only). */
  readonly v9ProveRoundBroker?: V9ProveRoundBroker | null
  /** The run's live LLM port: its ONE turn driver + the tactical pool's model and effective context window. */
  readonly v9Llm?: V9SeamLlm | null
  readonly v9Transport?: Option7HttpTransport | null
  readonly v9RaceTransport?: Option7RaceTransport | null
  readonly v9WebSocketTransport?: V9WebSocketTransport | null
  /** The run's real broker-proxied `ScopedBrowser`, grant-bound to the approved origins (`bindScopedBrowserGrant`). */
  readonly browser: ScopedBrowserRuntime | null
  readonly personaLedger?: PersonaObjectLedger | null
  readonly wireCatalog?: WireTemplateCatalog | null
  readonly credentialProvenance?: CredentialProvenanceStore | null
  readonly frontierStore?: AssetFrontierStoreOptions
  /**
   * C24 pre-swarm `$0` Autorize / matrix-sweep stage: a frozen result, or the live concurrent-stage handle (agentic
   * `RunSession`) + the run's Plane-1 captured wire (`RunSession` / `RunGraph`).
   */
  readonly preSwarm?: Option7PreSwarmHandoff | PreSwarmHandle | null
  readonly capturedWireVault?: Pick<CapturedWireVaultPort, 'listTemplates' | 'getById'> | null
  readonly policyLeads?: readonly MissingRoleGuardLead[]
  /** The session's full host role premises (parity with the `--no-llm` floor). */
  readonly hostRolePremises: readonly IntraTenantRolePremise[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly onEvent?: (kind: string, message: string, detail: Record<string, unknown>) => void
  readonly v9RepoDir?: string | null
  readonly codeAuditHypotheses?: readonly CodeAuditHypothesis[]
  readonly dataAccessObligations?: readonly DataAccessObligation[]
  readonly runtimeServerActions?: readonly RuntimeServerAction[]
  readonly routes?: readonly GridRoute[]
  readonly allowedOrigins?: readonly string[]
  readonly assetConcurrency?: number
  readonly maxTurnsPerBranch?: number
  readonly principals?: readonly GridPrincipal[]
  readonly principalScopePolicy?: PrincipalScopePolicy | readonly string[]
  readonly edgeProtectedOrigins?: readonly string[]
  readonly swarmRuntime?: {
    readonly factLog?: HostFactLog | null
    /** The run's pure `shell_exec` worker pool (`/repos` + sticky `/kovo-scratch` / `/kovo-shared`; no `/kovo-rpc`). */
    readonly workerShellPool?: WorkerShellPool | null
    /** The run's persistent `/kovo-scratch` root (`<dataDir>/scratch/<runId>`), read by the operator run-file viewer. */
    readonly runScratchDir?: string | null
    readonly closeWorkerShellPool?: () => Promise<void>
    readonly verifyFinding?: ((args: VerifyFindingArgs) => Promise<VerifyFindingOutcome>) | null
    readonly hostBreaker?: SwarmQuarantineView | null
    readonly personas?: ReadonlyMap<string, ResolvedPersona>
    /** The run's live same-tenant role-denial ledger (fed by broker egress): RBAC premise witnesses. */
    readonly liveRoleDenialLedger?: LiveRoleDenialLedger | null
    /** The run's silent kernel-rejection tap (`ReviewLeadEscrow`): rejected proof rounds become leads. */
    readonly leadTap?: LeadRejectionTap | null
    /** Store a host-confirmed proof script as its finding's Gate-6 retest artifact (`finding_prove_artifacts`). */
    readonly persistProveArtifact?: ((findingId: string, artifact: PersistedProveArtifact) => void) | null
    /** Persist a prove-host 2-round receipt no `verify_finding` oracle re-settles (`file_boundary`, `auth_state_machine`). */
    readonly persistHostConfirmedReceipt?: PersistHostConfirmedReceipt | null
    /** The run's canary broker as the coding prove host's OOB custody (`bindBrokerOobCustody`). */
    readonly oobCustody?: ProveOobCustodyPort | null
  }
  readonly deadlineMs?: number
  readonly maxDurationMs?: number
  readonly budgetUsd?: number
  readonly signal?: AbortSignal
  readonly shouldStop?: () => string | null
  readonly onFact?: (fact: Option7FactRecord) => void
  readonly onTurn?: (record: Option7TurnRecord) => void
  readonly transcript?: { readonly directory: string; readonly sessionId: string; readonly secrets?: readonly NamedSecret[] } | null
  readonly getMetrics?: () => {
    readonly probesSent: number
    readonly costUsd: number
    readonly tokens: number
    readonly confirmedPersisted: number
    readonly elapsedMs: number
    readonly terminationReason: string
  }
  readonly onComplete?: (result: Option7RunResult) => void
  readonly onError?: (err: unknown) => void
}

