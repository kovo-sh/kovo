/**
 * The coding-swarm run stop gate (C87 M3, extracted from `coordinator-engine.ts`): ONE abort controller, the run's
 * first typed trip (`RunStopTrip`), the operator's USD + deadline admission check (`OperatorBudget`) and a REACTIVE
 * deadline timer. The timer is armed at the config's live deadline (`cfg.deadlineMs` is a stall-credited read on the
 * live seam): a fire before the — meanwhile credited — deadline re-arms at the moved deadline, a fire at / after it
 * trips `stop('deadline')`, ending every child then instead of at its next polled boundary.
 *
 * Admission and cancellation are separate: an operator spend trip (`usd_budget` / `turn_budget`) only closes admission
 * (`open()` refuses every later turn), so a round already on the wire, which costs no LLM spend, still settles and
 * persists. The deadline timer stays armed behind it. The deadline closes admission of turns AND script rounds; when
 * script rounds (`observe()`: proof and explore) are in flight, the abort waits for them to settle, at most
 * `runSettleGraceMs` past the deadline itself: the deadline sits one reserve inside the outer hard stop and the grace is half of it, so a trip that
 * fires late (a blocked event loop) spends its grace instead of moving the settle past the hard stop. A run whose fork
 * checkouts wait on slow boots gets a grace as long as its latest measured wait: the gate closes admission that much
 * earlier (`runDeadlineReserveMs`), so the settle still ends at the same instant. Every other
 * trip (operator cancel, failure) aborts the controller at once, also inside that grace. An upstream abort that lands at
 * or after the deadline, before the timer callback ran, still aborts at once but is recorded as the `deadline` it is.
 *
 * Teardown is `dispose()`: it clears the timer and aborts the controller WITHOUT a trip, so a run that ended on its own
 * records no spurious `coding_swarm.stop_gate.*` counter (the retired `run_end` trip).
 */
import {
  runDeadlineReserveMs,
  runSettleGraceMs,
} from '../../core/budgets/run-safety-budgets-deadline.ts'
import type { HostRuntime, HostTimer } from '../../core/fx/host-runtime.ts'
import type {
  KovoEngineConfig,
  KovoScanRuntime,
  TerminalDisposition,
} from '../../core/ports/kovo-scan-runtime.ts'
import { OpenProofs } from './loop-end-facts.ts'
import { assertNever, type RunTimeHorizon } from './seam-contracts.ts'
import {
  STOP_GATE_TRIPPED_COUNTER_PREFIX,
  type OperatorBudget,
  type SwarmBodyStopReason,
  type SwarmGateStopReason,
  type SwarmStopReason,
} from './types.ts'
import type { MinimalWorkerStopReason } from './worker-loop.ts'

/** Node's `setTimeout` delay is a signed 32-bit int (a larger delay fires at once): longer waits re-arm in steps. */
const NODE_TIMER_MAX_DELAY_MS = 2 ** 31 - 1

/** Every reason the gate trips on (the teardown `run_end` is `dispose()`, never a trip). */
export type RunStopTrip = Exclude<SwarmGateStopReason, 'run_end'>

/** The operator's budget from the engine config: the wall clock binds only when the operator set a deadline. */
export function operatorBudgetOf(
  cfg: Pick<KovoEngineConfig, 'budgetUsd' | 'deadlineMs'>,
): OperatorBudget {
  const { budgetUsd, deadlineMs } = cfg
  return deadlineMs === undefined
    ? { kind: 'usd_only', budgetUsd }
    : { kind: 'usd_and_deadline', budgetUsd, deadlineMs }
}

/** The engine-config horizon kind (deadline + signal together, or why not); the deadline itself is read live. */
export function engineHorizonKind(cfg: KovoEngineConfig): RunTimeHorizon['kind'] {
  return cfg.deadlineMs !== undefined && cfg.signal !== undefined ? 'bounded' : 'unbounded_test'
}

/**
 * What a trip does to work already running: `drain` lets it settle (no new turn is admitted), `settle` waits only for
 * the script rounds in flight, inside a bounded grace, then cancels; `abort` cancels it at once.
 */
function tripEffect(trip: RunStopTrip): 'drain' | 'settle' | 'abort' {
  switch (trip) {
    case 'usd_budget':
    case 'turn_budget':
      return 'drain'
    case 'deadline':
      return 'settle'
    case 'upstream_aborted':
    case 'origin_liveness_lost':
    case 'worker_failed':
    case 'root_failed':
    case 'engine_error':
      return 'abort'
    default:
      return assertNever(trip, 'RunStopTrip')
  }
}

/** The reason of the gate's abort signal. */
export class RunStoppedError extends Error {
  readonly why: SwarmGateStopReason
  constructor(why: SwarmGateStopReason) {
    super(`coding-swarm-coordinator stopped: ${why}`)
    this.why = why
  }
}

export class RunStopGate {
  readonly controller = new AbortController()
  /** The run's first trip (its recorded stop reason); `null` while the gate is open or after a plain `dispose()`. */
  first: RunStopTrip | null = null
  /** The proof attempts in flight. */
  readonly proofs = new OpenProofs()
  private firstTripSeen: (() => void) | null = null
  private readonly rt: KovoScanRuntime
  private readonly cfg: KovoEngineConfig
  private readonly budget: OperatorBudget
  private readonly runtime: HostRuntime
  /** The deadline timer; once the deadline tripped, the settle-grace timer. */
  private timer: HostTimer | null = null
  private deadlinePassed = false
  private activeRounds = 0
  /** The window left when the gate opened: what the grace is a share of. */
  private readonly windowMs: number
  /** The latest measured fork checkout wait of the observed runtime (`null`: none yet). */
  private forkBootMs: () => number | null = () => null

  constructor(rt: KovoScanRuntime, cfg: KovoEngineConfig) {
    this.rt = rt
    this.cfg = cfg
    this.budget = operatorBudgetOf(cfg)
    this.runtime = rt.hostRuntime
    // Sized from the window left at the start, never more than the grace the run's whole duration would give.
    const deadline = this.runDeadlineMs()
    this.windowMs = deadline === null ? 0 : deadline - this.runtime.wallNow()
    this.armDeadline()
  }
  get signal(): AbortSignal {
    return this.controller.signal
  }
  /**
   * Trip the gate: the first trip is counted (`coding_swarm.stop_gate.<trip>`) and is the run's stop reason. A later
   * aborting trip (the deadline behind a spent budget) still cancels what the first one left draining. An upstream
   * abort racing the timer of a deadline already reached records `deadline`; what it does to running work is unchanged.
   */
  stop(reason: RunStopTrip): false {
    if (this.first === null) {
      const lateAbort = reason === 'upstream_aborted' && this.deadlineReached()
      if (lateAbort) this.deadlinePassed = true
      const trip = lateAbort ? 'deadline' : reason
      this.first = trip
      this.rt.telemetry.recordCounter(`${STOP_GATE_TRIPPED_COUNTER_PREFIX}${trip}`)
      this.firstTripSeen?.()
    }
    const effect = tripEffect(reason)
    switch (effect) {
      case 'drain':
        break
      case 'settle':
        this.settleRounds()
        break
      case 'abort':
        this.abort(reason)
        break
      default:
        assertNever(effect, 'RunStopTrip effect')
    }
    return false
  }
  /** `seen` runs at the first trip, before the trip cancels anything; now when the gate already tripped. */
  onFirstTrip(seen: () => void): void {
    if (this.first === null) this.firstTripSeen = seen
    else seen()
  }
  /** `rt` whose real proof and explore rounds the deadline waits for, and which it no longer admits once passed. */
  observe<R extends KovoScanRuntime>(rt: R): R {
    const { kernel: k } = rt
    this.forkBootMs = () => k.observedForkBootMs()
    const kernel: KovoScanRuntime['kernel'] = {
      ...k,
      runExploreScript: input => this.trackRound(() => k.runExploreScript(input)),
      runProofScript: async input => {
        if (input.dryRun === true) return k.runProofScript(input) // static preflight, not a round
        return this.trackRound(() => this.proofs.watch(input, () => k.runProofScript(input)))
      },
    }
    return { ...rt, kernel }
  }
  /** Run one admitted script round, counted in flight until it settles. */
  private async trackRound<T>(round: () => Promise<T>): Promise<T> {
    this.assertRoundAdmitted()
    this.activeRounds += 1
    try {
      return await round()
    } finally {
      this.activeRounds -= 1
      // Next timer turn: the caller books the outcome (board, ledger) before the abort reaches it.
      if (this.deadlinePassed && this.activeRounds === 0 && !this.signal.aborted)
        this.abortAfter(0, 'proofs_settled')
      else if (!this.deadlinePassed) this.rearmDeadline() // the round may have measured a fork boot
    }
  }
  private assertRoundAdmitted(): void {
    if (this.deadlineReached()) this.stop('deadline')
    if (!this.deadlinePassed) return
    this.rt.telemetry.recordCounter('coding_swarm.deadline_settle.round_refused')
    throw new Error('the run deadline passed: no new round may start')
  }
  /** The deadline passed: abort now, or once the rounds in flight settled (at most the grace past the deadline). */
  private settleRounds(): void {
    if (this.deadlinePassed || this.signal.aborted) return
    this.deadlinePassed = true
    const graceMs = this.settleGraceLeftMs()
    if (this.activeRounds === 0 || graceMs === 0) return this.abort('deadline')
    this.rt.telemetry.recordCounter('coding_swarm.deadline_settle.deferred', this.activeRounds)
    this.abortAfter(graceMs, 'grace_expired')
  }
  /** What is left of the grace now: it ends one grace past the live deadline, however late the trip fired. */
  private settleGraceLeftMs(): number {
    const deadline = this.deadlineMs()
    if (deadline === null) return 0
    const graceMs = runSettleGraceMs(this.windowMs, this.forkBootMs())
    const leftMs = deadline + graceMs - this.runtime.wallNow()
    return Math.min(graceMs, Math.max(0, leftMs))
  }
  private abortAfter(ms: number, why: 'proofs_settled' | 'grace_expired'): void {
    this.clearTimer()
    this.timer = this.runtime.schedule(
      ms,
      () => {
        this.rt.telemetry.recordCounter(`coding_swarm.deadline_settle.${why}`)
        this.abort('deadline')
      },
      'ref',
    )
  }
  /** Teardown: clear the deadline timer and abort any straggler (never a trip, never counted). */
  dispose(): void {
    this.abort(this.first ?? 'run_end')
  }
  private abort(why: SwarmGateStopReason): void {
    this.clearTimer()
    if (!this.signal.aborted) this.controller.abort(new RunStoppedError(why))
  }
  /** The run's USD budget remains (a pure read; `open()` trips `usd_budget` when it does not). */
  withinBudget(): boolean {
    return this.rt.telemetry.spendUsd() < this.budget.budgetUsd
  }
  /** Admission of new work: `false` from the first trip on, whether or not that trip aborted the running work. */
  open(): boolean {
    const refusal = this.refusal()
    switch (refusal) {
      case null:
        return true
      case 'closed':
        return false
      case 'usd_budget':
      case 'deadline':
        return this.stop(refusal)
      default:
        return assertNever(refusal, 'AdmissionRefusal')
    }
  }
  /** Why new work is refused now (`closed`: already tripped or aborted), `null` while admitted. Pure. */
  private refusal(): 'closed' | 'usd_budget' | 'deadline' | null {
    if (this.first !== null || this.signal.aborted) return 'closed'
    if (!this.withinBudget()) return 'usd_budget'
    return this.deadlineReached() ? 'deadline' : null
  }
  /** The live admission deadline is now or past (`false` without one), whether or not its timer fired yet. */
  private deadlineReached(): boolean {
    const deadline = this.deadlineMs()
    return deadline !== null && this.runtime.wallNow() >= deadline
  }
  /** The live admission deadline: the run's own, less what a slow fork boot adds to the reserve; `null` without one. */
  private deadlineMs(): number | null {
    const deadline = this.runDeadlineMs()
    if (deadline === null) return null
    const { windowMs } = this
    return (
      deadline -
      (runDeadlineReserveMs(windowMs, this.forkBootMs()) - runDeadlineReserveMs(windowMs))
    )
  }
  /** The run's live deadline (`cfg.deadlineMs` moves with every credited provider stall); `null` without one. */
  private runDeadlineMs(): number | null {
    switch (this.budget.kind) {
      case 'usd_and_deadline':
        return this.cfg.deadlineMs ?? this.budget.deadlineMs
      case 'usd_only':
        return null
      default:
        return assertNever(this.budget, 'OperatorBudget')
    }
  }
  /** (Re-)arm the deadline timer at the live deadline; a passed deadline stops the run now. */
  private armDeadline(): void {
    this.timer = null
    const deadline = this.deadlineMs()
    if (deadline === null || this.signal.aborted) return
    const waitMs = deadline - this.runtime.wallNow()
    if (waitMs <= 0) {
      this.stop('deadline')
      return
    }
    this.timer = this.runtime.schedule(
      Math.min(waitMs, NODE_TIMER_MAX_DELAY_MS),
      () => this.armDeadline(),
      'ref',
    )
  }
  /** Re-arm after a round settled: a deadline that moved into the past still trips on a later timer turn. */
  private rearmDeadline(): void {
    const deadline = this.deadlineMs()
    if (deadline === null || this.signal.aborted) return
    this.clearTimer()
    const waitMs = Math.max(0, deadline - this.runtime.wallNow())
    this.timer = this.runtime.schedule(
      Math.min(waitMs, NODE_TIMER_MAX_DELAY_MS),
      () => this.armDeadline(),
      'ref',
    )
  }
  private clearTimer(): void {
    this.timer?.dispose()
    this.timer = null
  }
}

/** The engine's ONE terminal disposition: the Root's accepted `finish_scan`, else the gate's first trip. */
export function terminalDisposition(
  accepted: TerminalDisposition | null,
  trip: RunStopTrip | null,
): TerminalDisposition {
  if (accepted !== null) return accepted
  if (trip === null) return 'inconclusive'
  switch (trip) {
    case 'usd_budget':
    case 'turn_budget':
      return 'budget'
    case 'deadline':
      return 'deadline'
    case 'upstream_aborted':
    case 'origin_liveness_lost':
    case 'worker_failed':
    case 'root_failed':
    case 'engine_error':
      return 'inconclusive'
    default:
      return assertNever(trip, 'RunStopTrip')
  }
}

/** How the body ended when no gate tripped (`agentic === null`: the Root never ran, which only a failure explains). */
function bodyStopReason(
  failed: boolean,
  agentic: { readonly rootExit: MinimalWorkerStopReason | null } | null,
): SwarmBodyStopReason {
  if (failed || agentic === null) return 'engine_error'
  return agentic.rootExit === 'empty_response' ? 'root_empty_response' : 'finished'
}

/** The run's ONE recorded stop reason: the gate's first trip, else how the body ended. */
export function runStopReason(
  trip: RunStopTrip | null,
  failed: boolean,
  agentic: { readonly rootExit: MinimalWorkerStopReason | null } | null,
): SwarmStopReason {
  return trip ?? bodyStopReason(failed, agentic)
}
