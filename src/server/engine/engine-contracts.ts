/**
 * Engine-neutral shared contracts: the HTTP egress request/response shapes, raw-capture side table, and the
 * Plane-1 pre-swarm handoff/stream types. Surviving production modules (`run-session-*`, `live-egress.ts`,
 * `live-adapters.ts`) import from here instead of the engine-specific `option7-types.ts`, which re-exports them.
 */
import type { NamedSecret } from '../redact.ts'
import type { AutorizeAnomalyDossier } from './autorize-dossier.ts'
import type { ExecutableLeadInput } from './engine-types.ts'
import type { PrincipalScopePolicy } from './proxy-grid.ts'

export type NonProbeArm = 'setup' | 'control'
export type ArmScopedPrincipalPolicy = PrincipalScopePolicy & {
  readonly armOnlyPrincipalIds?: readonly string[]
}

export interface EngineHttpRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly query?: Readonly<Record<string, string>>
  readonly body?: string
  readonly principalId?: string
  readonly capabilityId?: string
  readonly arm?: NonProbeArm
}

export interface EngineHttpResponse {
  readonly status: number
  readonly exchangeId: string
  readonly headers?: Readonly<Record<string, string>>
  readonly bodyText?: string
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

export function getRawCapture(res: EngineHttpResponse): RawResponseCapture | undefined {
  return RAW_CAPTURES.get(res)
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
  readonly aborted: boolean
  readonly slotsTotal?: number
  readonly slotsProbed?: number
  readonly slotsUnreached?: number
  readonly stopReason?: string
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
 * (`startAsyncPreSwarmStream`), handed to the engine as `Option7EngineDeps.preSwarm` (no side channel). Unconfirmed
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

/** Narrow `Option7EngineDeps.preSwarm` to the live concurrent-stage handle (vs a frozen handoff). */
export const isPreSwarmHandle = (
  p: Option7PreSwarmHandoff | PreSwarmHandle | null | undefined,
): p is PreSwarmHandle => p != null && 'kind' in p && p.kind === 'stream'
