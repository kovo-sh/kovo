/**
 * What the run timeline records of one sub-worker besides its turns: its start, its workspace and its stop
 * (`observability/loop-timeline.ts`). It only reads facts the pool and the board already hold.
 */
import { join } from 'node:path'
import { writeFileAtomic } from '../../core/scratch/shared-plane-files.ts'
import type { HeldLead } from '../../observability/loop-call-facts.ts'
import type { AgentCutOff } from '../../observability/loop-timeline.ts'
import { redact } from '../../redact.ts'
import type { RootWorkerSpec } from './root-orchestration.ts'
import type { SwarmWorkspace } from './run-artifacts.ts'
import { RunStoppedError } from './run-stop-gate.ts'
import { assertNever } from './seam-contracts.ts'
import type { SwarmBoard } from './swarm-board.ts'
import { isRootConversationId } from './types.ts'
import type { MinimalSwarmRuntime } from './worker-loop.ts'
import { WorkerStopRequest, type WorkerStopCause } from './worker-stop-cause.ts'

/** The system prompt every sub-worker of the run shares, in the engine's scratch root. */
const PROMPT_FILE = 'sub-agent-system-prompt.md'

/** The pool's run-wide parts a sub-worker's records read. */
interface WorkerTimelineRun {
  readonly rt: Pick<MinimalSwarmRuntime, 'loopTimeline' | 'timeline' | 'vaultSecrets'>
  readonly board: SwarmBoard
  readonly scratchRoot: string
  /** The run's own signal, not the sub-worker's. */
  readonly signal: AbortSignal
}

export interface WorkerTimeline {
  /** Runs `open` at once and returns its own promise. */
  openWorkspace(
    open: () => Promise<SwarmWorkspace | undefined>,
  ): Promise<SwarmWorkspace | undefined>
  /** The leads it holds a claim on. Read before its stop reaches the board, which gives the claims back. */
  heldLeads(): readonly HeldLead[]
  /** Only the first stop counts: an abandoned sub-worker may still settle later. */
  stopped(cause: WorkerStopCause, report: string, unsettled: readonly HeldLead[]): void
}

/** What cut a sub-worker off: the run's own end, else who asked for its own stop. */
function cutOffOf(run: AbortSignal, own: AbortSignal): AgentCutOff {
  if (!run.aborted)
    return own.reason instanceof WorkerStopRequest ? own.reason.kind : 'stopped_by_root'
  if (!(run.reason instanceof RunStoppedError)) return 'run_stopped'
  const { why } = run.reason
  switch (why) {
    case 'deadline':
      return 'deadline_passed'
    case 'usd_budget':
    case 'turn_budget':
      return 'budget_spent'
    case 'run_end':
    case 'upstream_aborted':
    case 'origin_liveness_lost':
    case 'worker_failed':
    case 'root_failed':
    case 'engine_error':
      return 'run_stopped'
    default:
      return assertNever(why, 'SwarmGateStopReason')
  }
}

/** Records the start now. `signal` is the sub-worker's own. */
export function startWorkerTimeline(
  run: WorkerTimelineRun,
  spec: RootWorkerSpec,
  sessionId: string,
  signal: AbortSignal,
): WorkerTimeline {
  const { rt, board, scratchRoot } = run
  const { workerId, area, brief, start } = spec
  const { lead } = start
  const life = rt.loopTimeline.startAgent({
    ...{ agentId: workerId, sessionId, signal, role: 'worker', area, brief },
    route: spec.lead.route,
    start: { by: 'root', toolCallId: start.toolCallId },
    lead: lead && {
      seq: lead.seq,
      postedBy: isRootConversationId(lead.postedBy) ? 'root' : lead.postedBy,
    },
    scrub: text => redact(text, rt.vaultSecrets()),
    cutOffBy: () => cutOffOf(run.signal, signal),
    savePrompt: text => {
      writeFileAtomic(join(scratchRoot, PROMPT_FILE), text, 0o600)
      return rt.timeline.files(scratchRoot, [PROMPT_FILE])[0]!
    },
  })
  return {
    openWorkspace: open =>
      life.workspace(open, opened => opened?.scratchDir ?? join(scratchRoot, workerId)),
    heldLeads: () =>
      board.leads
        .rows()
        .flatMap(({ lead: held, state }) =>
          state.kind === 'claimed' && state.workerId === workerId
            ? [{ seq: held.seq, route: held.route }]
            : [],
        ),
    stopped: (cause, report, unsettled) =>
      life.stopped(() => ({
        ...{ cause, report, unsettled },
        confirmed: board
          .readDeltaSince(0)
          .events.flatMap(e =>
            e.kind === 'confirmed' && e.workerId === workerId
              ? [{ oracle: e.oracle, receiptId: e.receiptId }]
              : [],
          ),
      })),
  }
}
