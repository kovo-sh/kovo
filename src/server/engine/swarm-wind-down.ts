import type { SwarmBlackboardSnapshot, SwarmConfirmedFinding } from './swarm-blackboard.ts'
import type {
  SwarmWorkerStopReason,
  SwarmWorkerSummary,
  TurnTerminationReason,
} from './swarm-worker.ts'

/** Structural view of the run's `OriginBudgetBreaker` (the run's breaker is injected, never constructed here). */
export interface SwarmQuarantineView {
  check(origin: string): { readonly quarantined: boolean }
}

/** White-box Code Auditor outcome carried on the swarm run result. */
export interface CodeAuditorSummary {
  readonly workerId: string
  readonly turnsUsed: number
  readonly blueprintsEmitted: number
  readonly stopReason: SwarmWorkerStopReason
  readonly terminationReason?: TurnTerminationReason
  /** The audit ended on the run wind-down (no new missions leased after it). */
  readonly woundDown?: true
}

export interface SwarmRunResult {
  readonly runId: string
  readonly workers: readonly SwarmWorkerSummary[]
  /** Tier-0 `autorize/*` units scheduled from the pre-swarm dossiers. */
  readonly autorizeUnits: number
  readonly confirmedFindings: readonly SwarmConfirmedFinding[]
  readonly turnsUsed: number
  readonly durableTranscriptTurns: number
  readonly transcriptInvariantOk: boolean
  readonly originsVisited: readonly string[]
  readonly originsQuarantined: readonly string[]
  readonly originsUncovered: readonly string[]
  readonly siblingSweepsSpawned: number
  readonly spawnRejected: number
  readonly peakConcurrency: number
  readonly blackboard: SwarmBlackboardSnapshot
  /** Streaming Code Auditor outcome (`null` when no white-box repo was attached). */
  readonly codeAuditor: CodeAuditorSummary | null
  /** Soft wind-down entered before the run ended (`null` when the run never crossed the threshold). */
  readonly windDown: SwarmWindDownState | null
  /** Streamed blueprint verification accounting (launched / confirmed / refuted / still queued). */
  readonly blueprintVerification: BlueprintQueueStats
}

export type SwarmWindDownTrigger = 'wall_clock' | 'spend'

export interface SwarmWindDownState {
  readonly trigger: SwarmWindDownTrigger
  /** The triggering budget share at entry (rounded to 3 decimals for telemetry). */
  readonly fraction: number
  readonly threshold: number
}

/** Snapshot of the queue's verification accounting (telemetry, never raw blueprint text). */
export interface BlueprintQueueStats {
  readonly queued: number
  readonly launched: number
  readonly confirmed: number
  readonly refuted: number
  readonly inconclusive: number
}

/**
 * Pure: the run-metrics `swarm` projection (`v9.option7.completed` detail). Lives beside the wind-down state so every
 * `SwarmRunResult` field the run summary reports (wind-down + blueprint verification accounting included) is projected
 * in one tested place instead of being dropped by a field-by-field copy at the call site.
 */
export function projectSwarmRunMetrics(swarm: SwarmRunResult) {
  return {
    workers: swarm.workers.length,
    turnsUsed: swarm.turnsUsed,
    durableTranscriptTurns: swarm.durableTranscriptTurns,
    transcriptInvariantOk: swarm.transcriptInvariantOk,
    siblingSweepsSpawned: swarm.siblingSweepsSpawned,
    originsVisited: swarm.originsVisited,
    originsQuarantined: swarm.originsQuarantined,
    peakConcurrency: swarm.peakConcurrency,
    codeAuditor: swarm.codeAuditor,
    blueprintUnits: swarm.blackboard.blueprints,
    blueprintsTruncated: swarm.blackboard.truncated.blueprints ?? 0,
    windDown: swarm.windDown,
    blueprintVerification: swarm.blueprintVerification,
  }
}
