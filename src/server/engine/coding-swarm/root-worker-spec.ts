/** What the Root's orchestrator hands the worker pool to start one sub-worker on. */
import type { WorkerContext } from './worker-context-fork.ts'
import type { SubWorkerDuty } from './worker-mode.ts'
import type { SettleableLead } from './worker-prefix-fork.ts'

/** The board lead a sub-worker follows, and the session that posted it. */
export interface FollowedLead {
  readonly seq: number
  readonly postedBy: string
}

/** What started a sub-worker, and on what. */
export interface WorkerStart {
  /** The Root's `spawn_worker` call. */
  readonly toolCallId: string
  readonly lead: FollowedLead | null
}

/** One sub-worker the Root launched. */
export interface RootWorkerSpec {
  readonly workerId: string
  readonly duty: SubWorkerDuty
  /** Canonical area (scopes the board leads and lifecycle it reads). */
  readonly area: string
  readonly brief: string
  /** The exact operation of the board lead it follows (`UNANCHORED_LEAD`: none named). */
  readonly lead: SettleableLead
  readonly start: WorkerStart
  /** How its conversation opens, and whether others may fork it. */
  readonly context: WorkerContext
}
