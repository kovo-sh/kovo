/** What one session of the worker loop (`worker-loop.ts`) is given, and the confirmation it scores. */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { SwarmSessionRole } from './root-session.ts'
import type { RunSharedPlane, SwarmWorkspace } from './run-artifacts.ts'
import type { SwarmBoard } from './swarm-board.ts'
import type { SwarmLlmPort } from './swarm-llm-types.ts'
import type { SwarmRunLedger } from './swarm-run-ledger.ts'
import type { MinimalSwarmRuntime } from './worker-loop.ts'

/** One kernel-settled confirmation a worker scored (receipt-bearing; `subject`: its method-exact operation, or `null`). */
export interface MinimalConfirmation {
  readonly oracle: string
  readonly subject: string | null
  /** The origin the host recorded its probe on (`null`: none attested). */
  readonly origin: CanonicalOrigin | null
  readonly receiptId: string
}

/** Where a session's commands run: its own container, or none (host-only scratch beside the run's one host plane). */
export type WorkerExecutionPlane =
  | { readonly kind: 'workspace'; readonly workspace: SwarmWorkspace }
  | { readonly kind: 'host_only'; readonly hostPlane: RunSharedPlane }

/** The run budget a session reports: the USD budget + live deadline read (epoch ms, `null` = none), or no bound at all. */
export type WorkerRunway =
  | {
      readonly kind: 'bounded'
      readonly budgetUsd: number
      readonly deadlineMs: () => number | null
    }
  | { readonly kind: 'unbounded' }

export interface MinimalWorkerOptions {
  readonly rt: MinimalSwarmRuntime
  readonly llm: SwarmLlmPort
  /** The run's one board: notes, leads, lifecycle and receipt-deduplicated confirmations. */
  readonly board: SwarmBoard
  readonly ledger: SwarmRunLedger
  readonly workerId: string
  readonly area: string
  readonly target: string
  /** Durable transcript session id (one per worker). */
  readonly sessionId: string
  /** This worker's private host scratch dir (spills + checkpoint + explore archive); the workspace's when bound. */
  readonly scratchDir: string
  readonly executionPlane: WorkerExecutionPlane
  readonly signal: AbortSignal
  /** Shared turn admission: `false` once the run's USD / turn budget refuses another LLM turn. */
  readonly admitTurn: () => boolean
  /** Resolved model-profile context window in tokens (`resolveProfileContextWindow`); drives the overflow guard. */
  readonly contextWindow: number
  /** Registered window-scaled in-context bound for one tool result (`resolveToolOutputMaxBytes`). */
  readonly toolOutputMaxBytes: number
  /** Root (control tools, non-terminal narration) or a Root-spawned child with its brief. */
  readonly role: SwarmSessionRole
  readonly runway: WorkerRunway
}
