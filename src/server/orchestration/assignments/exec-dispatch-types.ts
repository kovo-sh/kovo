/**
 * Type-only contracts for the exec dispatch scheduler (split out of `exec-dispatch.ts`, which
 * re-exports every public name here). No runtime code lives in this module.
 */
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
