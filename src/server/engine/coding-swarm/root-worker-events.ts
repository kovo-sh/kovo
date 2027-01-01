/**
 * What the Root's sub-workers have for it, pushed instead of polled. `SwarmWorkerPool` feeds one `RootWorkerEvents`
 * (each start, sign of progress and settled report); the Root's session reads it through `RootWorkerEventsPort`:
 *
 *   - peek / push / read: `peekEvents()` freezes the settled reports into one batch and returns that exact batch until the
 *     conversation holds it (`eventsShown`); `eventsRead` says that a served turn had it in context. A checkpoint in between
 *     (`conversationOpened`) therefore pushes it again, and a report settling during a model call belongs to the next batch
 *     (`worker-reports-machine.ts`).
 *   - park: `parkUntilEvent()` holds a Root with nothing to do at `$0` (no model call) until a worker settles, a finding
 *     is confirmed, a lead is posted while a prover slot is free and no fork of its auditor runs, the host raises an alert, a worker falls silent, or the
 *     run stops (`root-wake-state.ts`).
 *   - silence: a running worker without a turn, wire hop, prove or board post for `MAX_PROVE_ROUND_TIMEOUT_MS` (the
 *     longest legal round) is reported once per silent episode; any progress starts a new one.
 *
 * Wakes are read from state (queued reports, the board past the Root's read cursor), never from a flag a turn could miss.
 */
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import { MAX_PROVE_ROUND_TIMEOUT_MS } from '../../run-safety-budgets.ts'
import { keep } from '../../interlock/memory.ts'
import { boardLeadRows, type OpenBoardLead } from './root-finish-telemetry.ts'
import { shouldWakeRoot, type RootWakeEvent, type RootWakeSlots } from './root-wake-state.ts'
import type { SwarmBoard } from './swarm-board.ts'
import { On, Reports, reportsMachine, waitingIn } from './worker-reports-machine.ts'
import type { SwarmWorkerStatus } from './worker-stop-cause.ts'

/** Raw per-worker facts, host-counted at the worker's own runtime and board seams. */
export interface LiveWorkerCounters {
  readonly workerId: string
  readonly area: string
  readonly status: SwarmWorkerStatus
  readonly turns: number
  /** Host-recorded wire exchanges: direct broker sends + explore-round exchanges + non-dry-run prove timelines. */
  readonly wireHops: number
  /** Non-dry-run `kovo-run --prove` rounds the host ran for this child. */
  readonly proves: number
  /** Board `confirmed` events attributed to this child (live, one per boarded receipt). */
  readonly confirmed: number
  readonly elapsedSec: number
}

/** A settled worker: its final facts plus its final reply (or an explicit `empty_exit` line). */
export interface SettledWorkerReport extends LiveWorkerCounters {
  readonly summary: string
}

/** One push to the Root, frozen until a served turn read it. */
export interface PendingWorkerEventBatch {
  readonly batchId: string
  readonly reports: readonly SettledWorkerReport[]
  /** Every worker still running when the batch was formed. */
  readonly workers: readonly LiveWorkerCounters[]
  /** Leads opened or given back since the Root was last told. */
  readonly openLeads: readonly OpenBoardLead[]
  /** Every lead a session holds the claim of. */
  readonly heldLeads: readonly Required<
    Pick<OpenBoardLead, 'seq' | 'claimedBy' | 'priorAttempts'>
  >[]
  readonly quietWorkers: readonly { readonly workerId: string; readonly silentSec: number }[]
}

/** The Root session's side: take a batch, say what became of it, or park until there is something to read. */
export interface RootWorkerEventsPort {
  /** The batch the conversation does not hold yet; `null`: it holds it, or nothing settled and nobody is newly silent. */
  peekEvents(): PendingWorkerEventBatch | null
  /** The conversation holds the batch from now on. */
  eventsShown(): void
  /** A served turn had everything the conversation holds in context. */
  eventsRead(): void
  /** A checkpoint opened a conversation that holds no batch. */
  conversationOpened(): void
  /**
   * Resolves on an event the Root has not read, an abort of `signal`, or at once when no worker runs. `slots` is read at
   * every wake: a lead only wakes the Root while it could start a prover on it.
   */
  parkUntilEvent(signal: AbortSignal, slots: () => RootWakeSlots): Promise<void>
  hasActiveChildren(): boolean
  /** A settled report no served turn has read. */
  hasUncollectedEvents(): boolean
}

interface WorkerEventsSource {
  readonly board: SwarmBoard
  readonly runtime: HostRuntime
  /** The Root's board id: its read cursor is what a park compares the board with. */
  readonly rootId: string
  /** Facts of every running worker. */
  readonly running: () => readonly LiveWorkerCounters[]
  readonly counter: (name: string, delta?: number) => void
}

interface WorkerProgress {
  /** Monotonic time of its latest turn, wire hop, prove or board post. */
  readonly lastProgressMs: number
  /** The current silent episode was already put in a batch. */
  readonly reportedQuiet: boolean
}

/** A run has one main session, so its reports have one state. */
const ROOT = 'root'

export class RootWorkerEvents implements RootWorkerEventsPort {
  private readonly s: WorkerEventsSource
  private readonly reports = keep(reportsMachine, {
    born: Reports.None(),
    together: () => {},
    tools: {},
    crashed: (_, error) => {
      throw error // no state of the reports has work
    },
  })
  private batches = 0
  /** Every running worker. */
  private readonly progress = new Map<string, WorkerProgress>()
  private readonly waiters = new Set<() => void>()
  /** Board head when the Root was last told the open leads. */
  private leadsToldSeq = 0

  constructor(source: WorkerEventsSource) {
    this.s = source
  }

  private get state(): Reports {
    return this.reports.read(ROOT)
  }

  /** Settled reports the next batch hands over. */
  get queued(): number {
    return waitingIn(this.state).length
  }

  /** `workerId` started. */
  started(workerId: string): void {
    this.progress.set(workerId, this.progressNow())
  }

  /** `workerId` did something the host counts (a no-op for the Root, the host or a settled worker). */
  progressed(workerId: string): void {
    const before = this.progress.get(workerId)
    if (before === undefined) return
    this.progress.set(workerId, this.progressNow())
    if (before.reportedQuiet) this.wake() // a park armed no timer for it: its new episode needs one
  }

  settled(report: SettledWorkerReport): void {
    this.progress.delete(report.workerId)
    this.reports.send(ROOT, On.Arrived({ report }))
    this.wake()
  }

  /** Let every waiter re-read its condition. */
  wake(): void {
    for (const release of [...this.waiters]) release()
  }

  /** Resolves on the next `wake()` or an abort (`woken`), else after `ms` (`elapsed`; `null`: no timer). */
  next(signal: AbortSignal, ms: number | null): Promise<'woken' | 'elapsed'> {
    return new Promise(resolve => {
      const settle = (how: 'woken' | 'elapsed'): void => {
        timer?.dispose()
        this.waiters.delete(woken)
        signal.removeEventListener('abort', woken)
        resolve(how)
      }
      const woken = (): void => settle('woken')
      const timer = ms === null ? null : this.s.runtime.schedule(ms, () => settle('elapsed'), 'ref')
      this.waiters.add(woken)
      signal.addEventListener('abort', woken, { once: true })
    })
  }

  /** The leads opened since the Root was last told, and how many are open in all. */
  openLeadsDelta(): { readonly openLeadCount: number; readonly openLeads: OpenBoardLead[] } {
    const { board, counter } = this.s
    const cursor = { delivered: this.leadsToldSeq, read: this.rootReadSeq() }
    const { openLeadCount, opened } = board.leads.openSnapshot(cursor)
    const openLeads = boardLeadRows(opened)
    this.leadsToldSeq = board.head
    if (openLeads.length > 0) {
      counter('root.host_facts_injected')
      counter('root.open_leads_listed', openLeads.length)
    }
    return { openLeadCount, openLeads }
  }

  peekEvents(): PendingWorkerEventBatch | null {
    const { state } = this
    if (state.kind === 'Formed') return state.batch
    if (state.kind === 'Shown') return null
    const quietWorkers = this.newlyQuiet()
    if (state.kind === 'None' && quietWorkers.length === 0) return null
    for (const { workerId } of quietWorkers) {
      const at = this.progress.get(workerId)
      if (at !== undefined) this.progress.set(workerId, { ...at, reportedQuiet: true })
    }
    if (quietWorkers.length > 0) this.s.counter('root.events.quiet_workers', quietWorkers.length)
    this.batches += 1
    const batch: PendingWorkerEventBatch = {
      batchId: `e${this.batches}`,
      reports: waitingIn(state),
      workers: this.s.running(),
      openLeads: this.openLeadsDelta().openLeads,
      heldLeads: this.heldLeads(),
      quietWorkers,
    }
    this.reports.send(ROOT, On.BatchFormed({ batch }))
    return batch
  }

  eventsShown(): void {
    this.reports.send(ROOT, On.BatchShown())
  }

  eventsRead(): void {
    this.reports.send(ROOT, On.BatchRead())
  }

  conversationOpened(): void {
    this.reports.send(ROOT, On.ConversationOpened())
  }

  private heldLeads(): PendingWorkerEventBatch['heldLeads'] {
    const rows = this.s.board.leads.rows()
    return rows.flatMap(({ lead: { seq }, state, priorAttempts }) =>
      state.kind === 'claimed' ? [{ seq, claimedBy: state.workerId, priorAttempts }] : [],
    )
  }

  hasActiveChildren(): boolean {
    return this.progress.size > 0
  }

  hasUncollectedEvents(): boolean {
    return this.state.kind !== 'None'
  }

  async parkUntilEvent(signal: AbortSignal, slots: () => RootWakeSlots): Promise<void> {
    if (signal.aborted || !this.hasActiveChildren() || this.wakePending(slots())) return
    this.s.counter('root.parked')
    while (!signal.aborted && this.hasActiveChildren() && !this.wakePending(slots()))
      await this.next(signal, this.untilQuietMs())
  }

  dispose(): void {
    this.reports.send(ROOT, On.RunOver())
    this.progress.clear()
    this.wake()
  }

  private progressNow(): WorkerProgress {
    return { lastProgressMs: this.s.runtime.monotonicNow(), reportedQuiet: false }
  }

  /** The board seq the Root's latest served turn had in context. */
  private rootReadSeq(): number {
    return this.s.board.reads.of(this.s.rootId)
  }

  private wakePending(slots: RootWakeSlots): boolean {
    return this.unreadWakeEvents().some(e => shouldWakeRoot(e, slots))
  }

  /** Everything that happened since the Root's latest served turn. */
  private unreadWakeEvents(): readonly RootWakeEvent[] {
    const { events } = this.s.board.readDeltaSince(this.rootReadSeq())
    return [
      ...(this.hasUncollectedEvents() ? [{ kind: 'worker_settled' } as const] : []),
      ...this.newlyQuiet().map(() => ({ kind: 'worker_quiet' }) as const),
      ...events.map(event => ({ kind: 'board', event }) as const),
    ]
  }

  /** The workers whose silence reached the bound and is not reported yet. */
  private newlyQuiet(): PendingWorkerEventBatch['quietWorkers'] {
    const now = this.s.runtime.monotonicNow()
    return [...this.progress]
      .filter(([, p]) => !p.reportedQuiet && now - p.lastProgressMs >= MAX_PROVE_ROUND_TIMEOUT_MS)
      .map(([workerId, p]) => ({
        workerId,
        silentSec: Math.round((now - p.lastProgressMs) / 1000),
      }))
  }

  /** Time to the earliest unreported silence (`null`: every running worker's silence was reported). */
  private untilQuietMs(): number | null {
    const pending = [...this.progress.values()].filter(p => !p.reportedQuiet)
    if (pending.length === 0) return null
    const earliest = Math.min(...pending.map(p => p.lastProgressMs))
    return Math.max(0, earliest + MAX_PROVE_ROUND_TIMEOUT_MS - this.s.runtime.monotonicNow())
  }
}
