/**
 * Engine public barrel + the live execution seam contract (`V9Option7ExecutionSeam`) that `buildV9LiveSeam`
 * (`live-adapters.ts`) produces and the coding swarm (`coding-swarm/index.ts`) consumes.
 */
import { readEngineRunConfig } from '../core/config/index.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { CredentialProvenanceStore } from '../core/auth/credential-provenance.ts'
import type { CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import type { DataAccessObligation, GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import { attestSiblingRolePremise } from '../discovery/audit/sibling-role-attestation.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import type { LeadRejectionTap } from '../verify/leads/rejection-tap.ts'
import type { LiveRoleDenialLedger } from './live-role-denial-ledger.ts'
import type { NamedSecret } from '../redact.ts'
import type { ResourceSampleRow } from '../resource-harvest.ts'
import { ExploreRpcServer, SWARM_REPL_BROKER_EXCHANGES_RECORDED } from '../verify/rpc/explore-rpc.ts'
import type { IntraTenantRolePremise } from '../verify/inline/live-tenancy-verifier.ts'
import type {
  EngineHttpRequest,
  EngineHttpResponse,
  EngineRaceBurstRequest,
  Option7ConfirmedFinding,
  Option7FactRecord,
  Option7HttpTransport,
  Option7PreSwarmHandoff,
  Option7RaceTransport,
  Option7RunResult,
  Option7TurnDriver,
  Option7TurnRequest,
  Option7Wave2Stats,
  PreSwarmHandle,
} from './engine-contracts.ts'
import type {
  AssetFrontierStoreOptions,
  CodeAuditHypothesis,
  CrownJewelAsset,
  SecurityInvariant,
  SecurityInvariantKind,
} from './engine-types.ts'
import { computeV9DeadlineMs, type V9WebSocketTransport } from './live-adapters.ts'
import { createV9DurableTranscriptWriter, type Option7TurnRecord } from './live-transcript-writer.ts'
import type { Option7OracleHandlers } from './oracle-tool-handlers.ts'
import { PersonaObjectLedger } from './persona-object-ledger.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridPrincipal, GridRoute, PrincipalScopePolicy } from './proxy-grid.ts'
import type { RepoBashExecutor } from './repo-bash.ts'
import {
  createLocalLoopbackReplBackend,
  createSandboxReplPool,
  type SandboxReplPool,
} from './sandbox-repl.ts'
import type { SwarmQuarantineView } from './swarm-wind-down.ts'
import type { InvestigatorAction, Option7ToolMixCounts } from './tools/index.ts'
import {
  executeVerifyFinding,
  type VerifyFindingArgs,
  type VerifyFindingOutcome,
} from './tools/verify-finding.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'

export {
  attestSiblingRolePremise,
  createLocalLoopbackReplBackend,
  createSandboxReplPool,
  createV9DurableTranscriptWriter,
  executeVerifyFinding,
  ExploreRpcServer,
  SWARM_REPL_BROKER_EXCHANGES_RECORDED,
}
export type {
  CodeAuditHypothesis,
  CrownJewelAsset,
  EngineHttpRequest,
  EngineHttpResponse,
  EngineRaceBurstRequest,
  InvestigatorAction,
  Option7ConfirmedFinding,
  Option7FactRecord,
  Option7HttpTransport,
  Option7RaceTransport,
  Option7RunResult,
  Option7ToolMixCounts,
  Option7TurnDriver,
  Option7TurnRequest,
  Option7Wave2Stats,
  SecurityInvariant,
  SecurityInvariantKind,
}
export type {
  Option7AssistantOutput,
  Option7TurnEntry,
  Option7TurnRecord,
  V9DurableTranscriptWriter,
  V9DurableTranscriptWriterOptions,
} from './live-transcript-writer.ts'
export { hashContextPrefix } from './context-fork.ts'
export type { ContextMessage, ContextMessageRole, ForkBranch, ForkBranchResult } from './context-fork.ts'
export {
  assertV9ModelConfigured,
  bootstrapV9Routes,
  buildV9LiveSeam,
  computeV9DeadlineMs,
  executeV9BrokerWebSocket,
  resolveV9RepoDir,
  toBrokerRequest,
  V9_MODEL_REQUIRED_CODE,
} from './live-adapters.ts'
export type {
  LiveRunGraph,
  LiveRunSession,
  V9CoverageEntry,
  V9CoverageRecorder,
  V9CsrfMode,
  V9EgressCtx,
  V9EngineHttpRequest,
  V9LiveMetrics,
  V9TerminationReason,
  V9WebSocketCapableBroker,
  V9WebSocketRequest,
  V9WebSocketTransport,
} from './live-adapters.ts'
export type { GrepSourceArgs, ReadSourceArgs } from './source-tools.ts'
export {
  armedRunSeedSurface,
  armRunSeedSurface,
  disarmRunSeedSurface,
  MAX_SEED_SURFACE_LEADS,
  parseSeedSurfaceLeads,
} from './seed-surface.ts'
export type { SeedSurfaceConfig, SeedSurfaceLead } from './seed-surface.ts'
export {
  extractDeepEntityIds,
  hydratePersonaLedgerFromStorage,
  parsePersonaIdentity,
  PersonaObjectLedger,
  SECONDARY_FK_SLOTS,
} from './persona-object-ledger.ts'
export type {
  DeepExtractedEntityId,
  LiveResponseIngestInput,
  PersonaHint,
  PersonaObjectEntry,
  PersonaObjectMintSource,
  PersonaObjectQuery,
  PersonaRoleKind,
  RedirectOrPathIngestInput,
} from './persona-object-ledger.ts'
export {
  buildRedactedBodySkeleton,
  extractSafeProtocolHeaders,
  getRunWireCatalog,
  registerRunWireCatalog,
  unregisterRunWireCatalog,
  WireTemplateCatalog,
} from './wire-template-catalog.ts'
export type {
  RedactedBodySkeleton,
  WireBodyKind,
  WireExemplar,
  WireExemplarCaptureInput,
  WireProtocolHeaders,
} from './wire-template-catalog.ts'
export { resolveMatrixSweepActors } from './principal-topology.ts'
export type { MatrixSweepPersona } from './principal-topology.ts'
export type {
  MatrixSweepConfirmResult,
  MatrixSweepResult,
  MatrixSweepTelemetry,
} from './engine-contracts.ts'
export {
  enrichMatrixSweepRoutes,
  extractRouteHintsFromObligationFile,
  type EnrichMatrixSweepRoutesInput,
} from './static-obligation-sweep.ts'
export { createV9LiveOracleHandlers } from './oracle-tool-handlers.ts'
export type {
  BrowserVerifyArgs,
  BrowserVerifyOutcome,
  CheckCanaryArgs,
  CheckCanaryOutcome,
  MintCanaryArgs,
  MintCanaryOutcome,
  Option7OracleHandlers,
  SubmitVerifyScriptArgs,
  SubmitVerifyScriptOutcome,
} from './oracle-tool-handlers.ts'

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

export interface V9Option7ExecutionSeam {
  readonly storage: V9Option7StorageSeam
  /** The run's live LLM port: its ONE turn driver + the tactical pool's model and effective context window. */
  readonly v9Llm?: V9SeamLlm | null
  readonly v9Transport?: Option7HttpTransport | null
  readonly v9RaceTransport?: Option7RaceTransport | null
  readonly v9WebSocketTransport?: V9WebSocketTransport | null
  readonly personaLedger?: PersonaObjectLedger | null
  readonly wireCatalog?: WireTemplateCatalog | null
  readonly credentialProvenance?: CredentialProvenanceStore | null
  readonly frontierStore?: AssetFrontierStoreOptions
  readonly v9OracleHandlers?: Option7OracleHandlers | null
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
  readonly repoBash?: RepoBashExecutor
  readonly closeRepoBash?: () => Promise<void>
  readonly swarmRuntime?: {
    readonly factLog?: HostFactLog | null
    readonly sandboxReplPool?: SandboxReplPool | null
    readonly closeSandboxRepl?: () => Promise<void>
    readonly verifyFinding?: ((args: VerifyFindingArgs) => Promise<VerifyFindingOutcome>) | null
    readonly scriptRunExchanges?: Map<string, readonly string[]>
    readonly hostBreaker?: SwarmQuarantineView | null
    readonly personas?: ReadonlyMap<string, ResolvedPersona>
    /** The run's live same-tenant role-denial ledger (fed by broker egress): RBAC premise witnesses. */
    readonly liveRoleDenialLedger?: LiveRoleDenialLedger | null
    /** The run's silent kernel-rejection tap (`ReviewLeadEscrow`): rejected proof rounds become leads. */
    readonly leadTap?: LeadRejectionTap | null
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

/** The run's wall-clock deadline + USD budget, as the seam carries them. */
export interface V9RunBudget {
  readonly deadlineMs?: number
  readonly runStartedAtMs?: number
  readonly budgetUsd?: number
  readonly spentUsd?: () => number
}

const positiveNum = (v: unknown): number | undefined =>
  typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : undefined

/** Resolve the run's wall-clock deadline + USD budget from the seam (shared by every seam-hosted engine). */
export function resolveV9RunBudget(
  seam: V9Option7ExecutionSeam,
  runId: string,
  fallbackStartedAt: number,
): V9RunBudget {
  const elapsed = seam.getMetrics?.().elapsedMs
  const runStartedAtMs =
    typeof elapsed === 'number' && Number.isFinite(elapsed) && elapsed >= 0 ? Date.now() - elapsed : fallbackStartedAt
  const durationMs = positiveNum(seam.maxDurationMs) ?? readEngineRunConfig().maxDurationMs
  const deadlineMs = positiveNum(seam.deadlineMs) ?? (durationMs !== undefined ? computeV9DeadlineMs(runStartedAtMs, durationMs) : undefined)
  const readRun = (): ReturnType<V9Option7StorageSeam['run']> | null => {
    try { return seam.storage.run(runId) } catch { return null }
  }
  const budgetUsd = positiveNum(seam.budgetUsd) ?? positiveNum(readRun()?.budgetUsd)
  const spentUsd = (): number => Math.max(positiveNum(seam.getMetrics?.().costUsd) ?? 0, positiveNum(readRun()?.spentUsd) ?? 0)
  return {
    ...(deadlineMs !== undefined ? { deadlineMs, runStartedAtMs } : {}),
    ...(budgetUsd !== undefined ? { budgetUsd, spentUsd } : {}),
  }
}
