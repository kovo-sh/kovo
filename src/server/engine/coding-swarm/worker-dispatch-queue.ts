/**
 * The run's one sub-worker admission queue (`BITTER-LESSON-AUTO-PROVER`): the host starts one prover on every open board
 * lead a session authored by itself, and every free slot goes to the Root's finders first.
 *
 *   - Finders: a finder the Root spawned while provers hold the slots waits here instead of being refused, and starts in
 *     the next free slot. Only finders count against the finder ceiling, so no backlog of leads ever refuses one.
 *   - Provers: the queue is the board's own (`BoardLeadLifecycle.proverQueue`: one slot per lead seq, board order). Two
 *     leads on one `(origin, route, oracle)` are two provers: what counts as a duplicate is the model's call. A host
 *     wire-fact lead is a raw observation and never starts one: `launchProver` takes only a `ProvableLeadRow`,
 *     and its claim (`claimForSpawn`) aborts the run on a wire fact. A prover lost to a provider outage or a dead
 *     sandbox puts its lead back in the queue once; one that stopped any other way never does.
 *   - A lead that closes cancels its prover (`cancelProver`): a queued one has already left the board's queue, a running
 *     one is stopped through the pool, unless it closed the lead itself (it still owes its report).
 *
 * Work-conserving, with no share, ratio or cap of its own: `drain` fills whatever the run's live ceiling
 * (`liveMaxChildren`: host memory and the one shared burn meter) leaves open, and starts nothing once the run stopped
 * admitting work (an accepted `finish_scan`, a spent budget or a passed deadline).
 */
import type { LiveMaxSubWorkers } from '../../core/budgets/run-safety-budgets-workload.ts'
import type { LeadPacketReader } from './anchor-packet-attach.ts'
import {
  heldLeadLine,
  type BoardLeadHost,
  type LeadProverCancellation,
  type ProvableLeadRow,
} from './board-lead-lifecycle.ts'
import type { RootOrchestrationHost, RootWorkerSpec } from './root-orchestration.ts'
import { focusedWorkerBrief } from './root-spawn-focus.ts'
import { ROOT_ONLY_LEAD_AREA, WHOLE_TARGET_LEASE_AREA, type SwarmBoard } from './swarm-board.ts'
import type { WorkerMode } from './worker-mode.ts'

/** What the queue reads from the orchestrator that owns the run's budget, ids and topology. */
export interface WorkerDispatchPort {
  readonly board: SwarmBoard
  readonly host: Pick<
    RootOrchestrationHost,
    'launch' | 'stopWorker' | 'activeChildren' | 'activeModes' | 'counter'
  >
  readonly leadPacket: LeadPacketReader
  readonly readWire: BoardLeadHost['readWire']
  /** The run's next sub-worker id. */
  readonly nextWorkerId: () => string
  /** Live sub-worker ceiling of a `mode` spawn, over every running sub-worker. */
  readonly liveMaxChildren: (mode: WorkerMode) => LiveMaxSubWorkers
  /** Whether the run still starts queued work: no accepted finish, budget and window left. */
  readonly admitting: () => boolean
}

export class WorkerDispatchQueue {
  private readonly o: WorkerDispatchPort
  /** Accepted finders waiting for a slot, spawn order. */
  private finders: RootWorkerSpec[] = []

  constructor(o: WorkerDispatchPort) {
    this.o = o
  }

  get queuedFinders(): number {
    return this.finders.length
  }

  /** Open session-authored leads waiting for a prover: their first, or the one after an infra outage. */
  get queuedProvers(): number {
    return this.o.board.leads.proverQueue().length
  }

  /** The finders holding or waiting for a slot: what the finder ceiling is compared with. */
  finderLoad(): number {
    const { host } = this.o
    return host.activeChildren() - host.activeModes().prover + this.finders.length
  }

  /** Start an accepted finder now (`true`), or queue it ahead of every queued prover. */
  offerFinder(spec: RootWorkerSpec): boolean {
    this.finders.push(spec)
    this.drainFinders()
    return !this.finders.includes(spec)
  }

  /** Withdraw a finder that has not started; `false` when none is queued under that id. */
  withdrawFinder(workerId: string): boolean {
    const kept = this.finders.filter(f => f.workerId !== workerId)
    if (kept.length === this.finders.length) return false
    this.finders = kept
    this.o.board.releaseAttempt(workerId)
    this.o.host.counter('root.spawn.queued_finder_withdrawn')
    return true
  }

  /** Fill the free slots: every queued finder first, then one prover per queued lead. */
  drain(): void {
    const { board, host, liveMaxChildren, admitting } = this.o
    if (!admitting()) return
    this.drainFinders()
    while (this.finders.length === 0) {
      const next = board.leads.proverQueue()[0]
      if (next === undefined || host.activeChildren() >= liveMaxChildren('prover').maxChildren)
        return
      this.launchProver(next)
    }
  }

  /** A lead closed with its prover queued or running (`BoardLeadLifecycle.onProverCancelled`). */
  cancelProver(c: LeadProverCancellation): void {
    const { host } = this.o
    if (c.kind === 'queued') return host.counter('root.auto_prover.cancelled_queued')
    if (c.closedBy === c.workerId) return
    host.stopWorker(c.workerId, `lead #${c.seq} closed: ${c.reason}`)
    host.counter('root.auto_prover.cancelled_active')
  }

  private drainFinders(): void {
    const { host, liveMaxChildren } = this.o
    while (this.finders.length > 0) {
      if (host.activeChildren() >= liveMaxChildren('finder').maxChildren) return
      const spec = this.finders.shift()!
      this.launch(spec, () => spec)
    }
  }

  private launchProver({ lead }: ProvableLeadRow): void {
    const { board, leadPacket, nextWorkerId, readWire } = this.o
    const workerId = nextWorkerId()
    const { origin, route, oracle, targetArea } = lead
    const area = targetArea === ROOT_ONLY_LEAD_AREA ? WHOLE_TARGET_LEASE_AREA : targetArea
    const packet = leadPacket(lead.seq)
    this.launch({ workerId, area }, () => {
      const claim = board.leads.claimForSpawn(workerId, lead.seq, { readWire })
      if (claim.kind === 'refused')
        throw new Error(`WorkerDispatchQueue: queued lead #${lead.seq} refused: ${claim.reason}`)
      const focus = { mode: 'prover', attempt: null, lead, packet } as const
      const brief = focusedWorkerBrief(focus, null, heldLeadLine(lead))
      const anchor = { origin, route, oracle }
      const start = { by: 'kovo', lead: { seq: lead.seq, postedBy: lead.workerId } } as const
      return { workerId, area, mode: 'prover', brief, lead: anchor, start }
    })
  }

  /** Record the spawn, then start the session; a failed launch records `stopped`, which reopens a claim it took. */
  private launch(
    at: Pick<RootWorkerSpec, 'workerId' | 'area'>,
    specOf: () => RootWorkerSpec,
  ): void {
    const { board, host } = this.o
    const { workerId, area } = at
    board.recordWorkerLifecycle(workerId, { phase: 'spawned', area })
    let spec: RootWorkerSpec
    try {
      spec = specOf()
      host.launch(spec)
    } catch (err) {
      board.releaseAttempt(workerId)
      const cause = { kind: 'worker_error', status: 'launch_failed' } as const
      board.recordWorkerLifecycle(workerId, { phase: 'stopped', cause })
      throw err
    }
    host.counter('root.spawn')
    host.counter(`root.spawn.${spec.mode}`)
  }
}

/**
 * Coalesce every wake of one synchronous host step into one `run` right after it: a lead's own post, source anchor and
 * wire-fact binding are complete by then. `live` is re-read at the run; a throw goes to `fail`, never unhandled.
 */
export function coalescedWake(o: {
  readonly run: () => void
  readonly live: () => boolean
  readonly fail: (err: unknown) => void
}): () => void {
  let scheduled = false
  return () => {
    if (scheduled) return
    scheduled = true
    queueMicrotask(() => {
      scheduled = false
      if (!o.live()) return
      try {
        o.run()
      } catch (err) {
        o.fail(err)
      }
    })
  }
}
