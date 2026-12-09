/**
 * Engine-neutral shared contracts: the HTTP egress request/response shapes, raw-capture side table, and the
 * Plane-1 pre-swarm handoff/stream types, and the engine turn/fact/run-result contracts the live seam
 * (`live-adapters.ts`, `coding-swarm/`) and its turn sources share.
 */
import { createHash } from 'node:crypto'
import type { NamedSecret } from '../redact.ts'
import { assertNever } from '../run-status.ts'
import type { AutorizeAnomalyDossier } from './autorize-dossier.ts'
import type { CrownJewelAsset, ExecutableLeadInput, SecurityInvariantKind } from './engine-types.ts'
import type { ProviderCircuitRouterSnapshot } from './provider-circuit-breaker.ts'
import type { PrincipalScopePolicy } from './proxy-grid.ts'
import type { SwarmRunResult } from './swarm-wind-down.ts'
import type { InvestigatorAction, Option7ToolMixCounts } from './tools/index.ts'

export type ContextMessageRole = 'system' | 'user' | 'assistant' | 'tool'

/** One turn-driver context message (system prompt, dossier, assistant turn, or tool result). */
export interface ContextMessage {
  readonly role: ContextMessageRole
  readonly content: string
  readonly name?: string
}

/** Deterministic SHA-256 digest over the serialized message sequence (KV-prefix byte-identity contract). */
export function hashContextPrefix(messages: readonly ContextMessage[]): string {
  const serialized = JSON.stringify(
    messages.map(message => [message.role, message.name ?? '', message.content]),
  )
  return createHash('sha256').update(serialized, 'utf8').digest('hex')
}

export type NonProbeArm = 'setup' | 'control'
export type ArmScopedPrincipalPolicy = PrincipalScopePolicy & {
  readonly armOnlyPrincipalIds?: readonly string[]
}

/**
 * One in-memory multipart/form-data part on the engine seam: exactly one of `value` (UTF-8 text) or `contentBase64`
 * (raw binary bytes, sent verbatim as a `Buffer` on the wire). Never a host filesystem path.
 */
export interface EngineMultipartPart {
  readonly name: string
  readonly value?: string
  readonly contentBase64?: string
  readonly filename?: string
  readonly contentType?: string
}

export interface EngineHttpRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly query?: Readonly<Record<string, string>>
  readonly body?: string
  /** Structured multipart body (mutually exclusive with `body` / `bodyBase64`). */
  readonly multipartParts?: readonly EngineMultipartPart[]
  /** Raw non-UTF-8 request body as canonical base64 (mutually exclusive with `body` / `multipartParts`). */
  readonly bodyBase64?: string
  /** Isolated cookie/CSRF jar key (`explore:N`, prove rounds): exchanges sharing a key share one jar. */
  readonly session?: string
  readonly principalId?: string
  readonly capabilityId?: string
  readonly arm?: NonProbeArm
}

export interface EngineHttpResponse {
  readonly status: number
  readonly exchangeId: string
  readonly headers?: Readonly<Record<string, string>>
  readonly bodyText?: string
  /** True when the broker cut the body at its response-size cap (live broker transport). */
  readonly bodyTruncated?: boolean
  readonly stateMutated?: boolean
  readonly crossTenantData?: boolean
  readonly durationMs?: number
}

export type Option7HttpTransport = (req: EngineHttpRequest) => Promise<EngineHttpResponse>

export interface EngineRaceBurstRequest extends EngineHttpRequest {
  readonly count: number
  readonly timeoutMs?: number
}

export type Option7RaceTransport = (
  req: EngineRaceBurstRequest,
) => Promise<readonly EngineHttpResponse[]>

export type RawResponseCapture = {
  readonly body: string
  readonly headers: Readonly<Record<string, string>>
  readonly secrets?: readonly NamedSecret[]
}

const RAW_CAPTURES = new WeakMap<EngineHttpResponse, RawResponseCapture>()

export function attachRawCapture(
  res: EngineHttpResponse,
  raw: RawResponseCapture | null,
): EngineHttpResponse {
  if (raw) RAW_CAPTURES.set(res, raw)
  return res
}

/** Host-only read of the pre-heuristic-redaction capture attached to a live response (`null` when none). */
export function readRawCapture(res: EngineHttpResponse): RawResponseCapture | null {
  return RAW_CAPTURES.get(res) ?? null
}

/**
 * Why a pre-swarm sweep/replay stopped before exhausting its slots: the host run stop (`aborted` / `timed_out`) or a
 * registered stage ceiling (`PRE_SWARM_STAGE_DEADLINE_STOP_REASON`, `PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON`,
 * `PREPASS_REQUEST_CEILING_STOP_REASON`, `MATRIX_SWEEP_CONFIRM_RESERVE_STOP_REASON`).
 */
export type MatrixSweepStopReason =
  | 'aborted'
  | 'timed_out'
  | 'pre_swarm_stage_deadline'
  | 'pre_swarm_wallclock_ceiling'
  | 'prepass_request_ceiling'
  | 'confirm_grace_reserved'

/** How a pre-swarm sweep settled: it ran every planned slot, or a named stop cut it short. */
export type MatrixSweepStop =
  | { readonly kind: 'completed' }
  | { readonly kind: 'aborted'; readonly reason: MatrixSweepStopReason }

/** The telemetry / termination label of a settled sweep: `completed`, or the named stop reason. */
export function matrixSweepStopLabel(stop: MatrixSweepStop): MatrixSweepStopReason | 'completed' {
  switch (stop.kind) {
    case 'completed':
      return 'completed'
    case 'aborted':
      return stop.reason
    default:
      return assertNever(stop, 'Unexpected MatrixSweepStop')
  }
}

/** Pre-swarm `$0` stage summary (projected from the unified Plane-1 Autorize stage). */
export interface MatrixSweepResult {
  readonly sweepId: string
  readonly slotsPlanned: number
  readonly slotsExecuted: number
  readonly anomaliesFound: number
  readonly leadsProduced: readonly ExecutableLeadInput[]
  readonly anomalies?: readonly {
    readonly origin: string
    readonly method: string
    readonly slot: { readonly request: { readonly pathTemplate: string } }
  }[]
  readonly confirmedCount?: number
  readonly seededObjectsCount?: number
  readonly enrichedRoutesCount?: number
  readonly elapsedMs: number
  readonly stop: MatrixSweepStop
}

/**
 * One kernel-confirmed Plane-1 outcome (host-adjudicated through `adjudicateTranscriptWithChoreography` and persisted):
 * the secret-free attribution the engine ingests (`ingestPreSwarmConfirmed`).
 */
export interface PreSwarmConfirmedOutcome {
  readonly oracleId: string
  readonly vulnClass: string
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly title: string
  readonly reason: string
  readonly operationKey: string | null
  readonly exchangeIds: readonly string[]
}

export interface MatrixSweepConfirmResult {
  readonly confirmed: readonly PreSwarmConfirmedOutcome[]
  readonly findingIds: readonly string[]
  readonly remainingLeads: readonly ExecutableLeadInput[]
  readonly attempted: number
  readonly rejected: number
  readonly rejectedReasons: readonly string[]
  readonly elapsedMs: number
}

export interface MatrixSweepTelemetry {
  readonly note: string
  readonly fact: {
    readonly kind: 'note'
    readonly origin: string
    readonly summary: string
    readonly data: Record<string, unknown>
  }
}

/**
 * C25: the shared `$0` Plane-1 Autorize stage `RunSession` ran BEFORE the swarm:
 * its summary, its kernel-confirmed outcomes (already persisted; `findingId` from the run `FindingSink`), and
 * the frozen Autorize dossiers (unconfirmed ones become Tier-0 `autorize/*` units and `autorize_anomalies` rows).
 */
export interface Option7PreSwarmHandoff {
  readonly matrixSweep: MatrixSweepResult | null
  readonly confirmed: readonly {
    readonly outcome: PreSwarmConfirmedOutcome
    readonly findingId: string | null
  }[]
  readonly autorizeDossiers: readonly AutorizeAnomalyDossier[]
}

/** One kernel-confirmed (already persisted) pre-swarm outcome. */
export interface PreSwarmConfirmed {
  readonly outcome: PreSwarmConfirmedOutcome
  readonly findingId: string | null
}

export type PreSwarmOutcome =
  | { readonly ok: true; readonly handoff: Option7PreSwarmHandoff }
  | { readonly ok: false; readonly error: unknown }

export interface PreSwarmSettlement {
  readonly handoff: Option7PreSwarmHandoff | null
  /** Streamed units the drained swarm could no longer admit (published after it went idle). */
  readonly unadmittedUnits: number
}

/**
 * C32 W1: the typed live handle of the agentic pre-swarm stage that streams CONCURRENTLY with the T=0 swarm
 * (`startAsyncPreSwarmStream`), handed to the engine as the seam's `preSwarm` (no side channel). Unconfirmed
 * dossiers ride the run's swarm unit stream; kernel-confirmed outcomes reach the engine live through
 * `subscribeConfirmed` (buffered until it subscribes); `settle` holds the drained run open until the stage settles,
 * counts late units, emits `swarm.pre_swarm_async_settled` and rethrows a crashed stage. `settled` never rejects.
 */
export interface PreSwarmHandle {
  readonly kind: 'stream'
  settled(): Promise<PreSwarmOutcome>
  subscribeConfirmed(sink: (confirmed: PreSwarmConfirmed) => void): () => void
  settle(
    onEvent: (kind: string, message: string, detail: Record<string, unknown>) => void,
  ): Promise<PreSwarmSettlement>
}

/** Narrow the seam's `preSwarm` to the live concurrent-stage handle (vs a frozen handoff). */
export const isPreSwarmHandle = (
  p: Option7PreSwarmHandoff | PreSwarmHandle | null | undefined,
): p is PreSwarmHandle => p != null && 'kind' in p && p.kind === 'stream'

export interface Option7FactRecord {
  readonly kind: 'auth' | 'endpoint' | 'note' | 'policy_gap'
  readonly origin: string
  readonly summary: string
  readonly data?: Record<string, unknown>
}

export interface Option7TurnRequest {
  readonly asset: CrownJewelAsset
  readonly branchId: string
  readonly turn: number
  readonly messages: readonly ContextMessage[]
  readonly toolNames: readonly string[]
  readonly role?: 'tactical' | 'reasoning'
  readonly signal?: AbortSignal
  readonly settlesResults?: boolean
  /** Code Auditor shard size: scales the shard's reasoning-pool turn cap (`ReasoningPoolGovernor`). */
  readonly shardOps?: number
}

export type Option7TurnDriver = (
  request: Option7TurnRequest,
) => Promise<readonly InvestigatorAction[]>

export interface Option7Wave2Stats {
  readonly rounds: number
  readonly slices: number
  readonly turns: number
  readonly turnCap: number | null
  readonly skippedReason?: string
}

export interface Option7ConfirmedFinding {
  readonly findingId: string
  readonly assetId: string
  readonly invariantKind: SecurityInvariantKind
  readonly principalId: string
  readonly draftId: string
  readonly summary: string
  readonly terminal: {
    readonly origin: string
    readonly method: string
    readonly path: string
    readonly impactTier: string
  }
  readonly verifierReason: string
}

/** The engine run result the live seam reports through `onComplete` (projected by `coding-swarm/index.ts`). */
export interface Option7RunResult {
  readonly runId: string
  readonly assets: readonly CrownJewelAsset[]
  readonly forksCreated: number
  readonly prefixCachePreservedCount: number
  readonly negativeCacheHits: number
  readonly raceBurstsExecuted: number
  readonly autoCompiledDrafts: number
  readonly confirmedFindings: readonly Option7ConfirmedFinding[]
  readonly policyDenials: number
  readonly toolCounts: Option7ToolMixCounts
  readonly authXRaySummary: {
    readonly filesScanned: number
    readonly totalRoutes: number
    readonly asymmetryCount: number
    readonly highSeverityAsymmetryCount: number
    readonly crossServiceEdgeCount: number
    readonly guardConsistencyRatio: number
    readonly briefChars: number
    readonly error?: string
  } | null
  readonly circuitBreakerSnapshot: ProviderCircuitRouterSnapshot
  readonly turnsExecuted: number
  readonly notes: readonly string[]
  readonly matrixSweep?: MatrixSweepResult
  readonly swarm: SwarmRunResult
  readonly wave2?: Option7Wave2Stats
}
