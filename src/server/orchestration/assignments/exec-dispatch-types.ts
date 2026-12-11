/**
 * Type-only contracts for the exec dispatch scheduler (split out of `exec-dispatch.ts`, which
 * re-exports every public name here). No runtime code lives in this module.
 */
import type { RunSafetyBudgets } from '../../run-safety-budgets.ts'
import type { Run, Store } from '../../store.ts'

export interface PhaseRequestBudgets {
  /** Requests the deterministic floor (Phase A) may spend. */
  floor: number
  /** Requests agentic investigation (Phase B) may spend. Never borrowed from Phase A. */
  agent: number
}

/** Structured `(origin, METHOD, route, class)` target bound at chain-step creation. */
export interface StructuredStepTarget {
  origin: string
  method: string
  route: string
  vulnClass: string
}

export interface DispatchFunnelStep {
  id: string
  status: string
  dependsOnFactIds?: readonly string[]
  dependsOnStepIds?: readonly string[]
  sourceOrigins?: readonly string[]
}

export interface ReconcileUnavailableOriginStepsInput {
  storage: Pick<
    Store,
    | 'listChainSteps'
    | 'updateChainStep'
    | 'refreshReadyChainSteps'
    | 'event'
    | 'upsertCoverageEntry'
  >
  run: Run
  /** Currently quarantined origins -> quarantine record (`edge_protected` | `unreachable`). */
  quarantinedOrigins?: ReadonlyMap<string, QuarantinedOriginRecord>
  /** Origins whose defensive broker circuit breaker is currently open. */
  circuitOpenOrigins?: ReadonlySet<string>
  /** In-flight assignment IDs (running steps are never mutated mid-execution). */
  activeAssignmentIds?: ReadonlySet<string>
}

export interface ReconcileUnavailableOriginStepsResult {
  blockedForQuarantineIds: string[]
  blockedForCircuitIds: string[]
  restoredStepIds: string[]
  refreshed: boolean
}

export type OriginQuarantineReason = 'edge_protected' | 'unreachable'

export interface QuarantinedOriginRecord {
  origin: string
  reason: OriginQuarantineReason
  detail: string
  observedStatuses?: number[]
  requestsObserved?: number
  quarantinedAt?: number
  source: 'phase0_edge_protected' | 'phase0_dead_host' | 'telemetry_401_wall' | 'telemetry_52x_dead'
}

export interface QuarantineObservedExchange {
  origin: string
  status?: number | null
  error?: string | null
  personaHandle?: string | null
  pathAndQuery?: string
  createdAt?: number | null
  /** Assignment phase from `assignments.phase` (used to exclude arbitrary worker traffic). */
  assignmentPhase?: string | null
  /** Explicit probe provenance (`phase0`/`host` preferred; `worker` never triggers quarantine). */
  probeSource?: 'phase0' | 'host' | 'worker' | null
}

export interface DetectQuarantinedOriginsInput {
  approvedOrigins: readonly string[]
  /** Explicit uniform edge-protected origins reported by Phase-0 (string or structured entry). */
  edgeProtectedOrigins?: ReadonlyArray<
    string | { origin: string; reason?: string; status?: number; requestsUsed?: number }
  >
  /** Explicit dead/unreachable origins short-circuited by Phase-0. */
  skippedDeadHosts?: ReadonlyArray<{ origin: string; reason: string; requestsUsed?: number }>
  /** Observed HTTP exchanges / probe telemetry (per-origin sampled; host/Phase-0 probes preferred). */
  observedExchanges?: ReadonlyArray<QuarantineObservedExchange>
  /** Active authenticated personas with optional origin allowlist. */
  personas?: ReadonlyArray<{ handle?: string; originAllowlist?: readonly string[] | null }>
  /** Origins that have EVER recorded a live non-401/407/52x HTTP response during this run (lifetime immunity). */
  everLiveOrigins?: ReadonlySet<string>
  /** Origins that have EVER recorded any non-52x HTTP response during this run (never unreachable). */
  everReachableOrigins?: ReadonlySet<string>
  /** Optional overrides for `RunSafetyBudgets` quarantine thresholds (defaults via `resolveRunSafetyBudgets()`). */
  budgets?: Partial<
    Pick<
      RunSafetyBudgets,
      | 'originQuarantineMin52xCount'
      | 'originQuarantineMin401Count'
      | 'originQuarantineMinDistinctPaths'
      | 'originQuarantineWindowMs'
    >
  >
  /** Reference clock in epoch ms for `originQuarantineWindowMs` filtering (defaults to latest probe timestamp). */
  nowMs?: number
}

export interface DetectQuarantinedOriginsResult {
  quarantined: Map<string, QuarantinedOriginRecord>
  quarantinedSet: Set<string>
  activeOrigins: string[]
  records: QuarantinedOriginRecord[]
}

export interface TurnLatencySummary {
  samples: number
  p50: number
  p90: number
  /** Turns whose generation wall exceeded `stallMs`. */
  stallTurns: number
  stallMs: number
}

/** Run-level Phase-B throughput telemetry, mirrored into an event the scorecard can read. */
export interface AssignmentThroughputMetrics {
  reason: string
  assignmentsObserved: number
  assignmentsCompleted: number
  assignmentsPausedAtStop: number
  /** Assignment wall (dispatch → completion/stop) percentiles in ms. */
  assignmentWallP50: number
  assignmentWallP90: number
  assignmentWallSamples: number
  /** Wall p50 over assignments that reached `complete` (excludes wall-capped/failed attempts). */
  completedAssignmentWallP50: number
  completedAssignmentWallSamples: number
  /** Mean turns per observed investigation assignment. */
  turnsPerAssignment: number
  /** Turns saved by earned early exits (`agent.early_exit`) in this run. */
  earlyExitTurnsSaved: number
  providerStallTurns: number
  /** Bounded requeues triggered by the stall watchdog (max one per assignment). */
  providerStallRetries: number
  /** Times the per-turn no-token watchdog fired (28 s of silence). */
  providerStallTimeouts: number
  /** Wall estimated saved versus the previous 45–90 s generation watchdog, summed over timeouts. */
  providerStallWallSavedMs: number
  turnLatencyP50: number
  turnLatencyP90: number
  containersLaunched: number
  containersReused: number
  containerSessions: number
  coldContainerSessions: number
  idleWarmContainers: number
  warmCapacity: number
  /** `containersReused / containerSessions` (0..1); how often a session took a warm container. */
  containerReuseHitRate: number
  /** Warm pools retired because the run/tenant/credential-generation policy changed. */
  warmPoolPolicyRotations: number
  /** Clean bounded worker rotations enforced when an assignment hit its hard `wallClockMs` deadline. */
  wallClockRotations?: number
  /** Aggregated per-route proof-obligation stats forwarded from specialist sessions. */
  proofObligation?: {
    probedRoutes: number
    coveredRoutes: number
    gapRoutes: number
    demandedRoutes: number
    dischargedByGap: number
  }
  /** Aggregated coded proof-gap validation totals forwarded from specialist sessions. */
  gapValidation?: {
    accepted: number
    rejected: number
    byCode: Record<string, { accepted: number; rejected: number }>
  }
}
