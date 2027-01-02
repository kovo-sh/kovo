/**
 * C93 M1: the barrier-bounded clock of a proof round's host settlement phase (`layer: verify`).
 *
 * Settlement (anonymous controls, settlement replays, chain composite) runs after the script phase and BEFORE
 * `afterEach` cleanups, while the round still holds its exclusive origin quiesce leases. Its budget is
 * `min(operatorTimeoutMs, barrierHoldRemainingMs)`: the round's own operator timeout, cut short by the earliest
 * revocation deadline of an exclusive hold the round still holds (`OriginQuiesceBarrier.holdDeadlineMs`). A
 * settlement that outlived its hold would read a window the barrier no longer quiesces, so the clock expires first. The
 * hold on a round's private fork lane is renewed right before the clock is armed (`roundSettlementHoldsOf`).
 *
 * Every settlement send runs under ONE linked signal, `AbortSignal.any([settleAbort.signal, cancel])`: the run's
 * upstream cancellation aborts in-flight settlement sends immediately, the budget expiry aborts them at the deadline,
 * and phase end aborts any straggler. A hold the round lost (revoked, or a lease whose deadline cannot be read) arms
 * a zero budget: settlement never runs and the round rejects (fail closed), never settling an unquiesced window.
 */
import type {
  LeaseGone,
  OriginQuiesceHoldDeadline,
} from '../../boundary/transport/origin-quiesce-barrier.ts'
import type { HostRuntime, HostTimer } from '../../core/fx/host-runtime.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { ProveRoundClock } from './prove-realm-microtasks.ts'

type Counter = ((name: string, delta?: number) => void) | undefined

/** One held round lease's deadline read: the barrier's answer, or why the lease is gone. */
export type SettlementHoldRead =
  | OriginQuiesceHoldDeadline
  | { readonly kind: 'unreadable'; readonly code: LeaseGone['code'] }

/**
 * The settlement phase's budget: the operator timeout, a shorter remaining exclusive hold, or `hold_lost` (a held lease
 * revoked or unreadable: a zero budget, settlement refused before it starts).
 */
export type SettlementPhaseBudget =
  | { readonly kind: 'operator_timeout'; readonly budgetMs: number }
  | { readonly kind: 'barrier_hold'; readonly budgetMs: number }
  | { readonly kind: 'hold_lost'; readonly reason: string }

/** Why the settlement phase ended before settlement settled. */
export type SettlementPhaseEnd = 'deadline' | 'hold_lost' | 'cancelled'

/**
 * The durable sub-cause of a `settlement_phase_ended` rejection (a `control_or_budget_gap` fact): HOW the phase ended
 * and WHICH budget bounded it, so an operator timeout, a barrier-hold expiry and a lost hold stay distinguishable.
 */
export interface SettlementPhaseEndedGap {
  readonly gap: 'settlement_phase_ended'
  readonly end: SettlementPhaseEnd
  readonly budgetKind: SettlementPhaseBudget['kind']
}

/**
 * The clock ended the settlement phase (`settlement_clock_<end>`). A typed settlement-phase termination, never a
 * brokered-send transport failure or host glue: the round rejects through the ONE settlement mapping
 * (`settlementTransportRejection`) as `settlement_phase_ended` (`inconclusive`: the kernel never judged the claim).
 */
export class ProveSettlementPhaseEndedError extends Error {
  readonly reasonCode: `settlement_clock_${SettlementPhaseEnd}`
  readonly end: SettlementPhaseEnd
  readonly budget: SettlementPhaseBudget
  constructor(end: SettlementPhaseEnd, budget: SettlementPhaseBudget) {
    super(`host settlement phase ended (${end}): ${describeBudget(budget)}`)
    this.name = 'ProveSettlementPhaseEndedError'
    this.reasonCode = `settlement_clock_${end}`
    this.end = end
    this.budget = budget
  }

  /** The phase end's typed sub-cause (`end` + `budget.kind`), carried on the durable rejection facts. */
  gap(): SettlementPhaseEndedGap {
    return { gap: 'settlement_phase_ended', end: this.end, budgetKind: this.budget.kind }
  }
}

/** Armed settlement-phase signals -> their budget deadline on their runtime's monotonic clock (weak: dies with the phase). */
const phaseDeadlines = new WeakMap<
  AbortSignal,
  { readonly runtime: HostRuntime; readonly atMs: number }
>()

/**
 * Remaining settlement-phase budget (ms) of `signal` (inside settlement: `effectiveRoundSignal(state.signal)`). A
 * signal that is not an armed settlement phase's, or one already aborted, has `0` left (fail closed).
 */
export function settlementPhaseRemainingMs(signal: AbortSignal): number {
  const deadline = phaseDeadlines.get(signal)
  if (deadline === undefined || signal.aborted) return 0
  return Math.max(0, deadline.atMs - deadline.runtime.monotonicNow())
}

/**
 * Remaining budget (ms) of the host phase a call runs in, `signal` being the call's effective round signal: inside
 * settlement the settlement phase's own budget (the script clock has ended and its leftover bounds only stragglers),
 * else the round clock's. `undefined`: the round clock was never armed.
 */
export function phaseRemainingMs(
  clock: Pick<ProveRoundClock, 'drainTimeoutMs'>,
  signal: AbortSignal,
): number | undefined {
  return phaseDeadlines.has(signal) ? settlementPhaseRemainingMs(signal) : clock.drainTimeoutMs()
}

/** An armed settlement clock: its budget, the linked signal settlement sends run under, and its expiry. */
export interface SettlementClock {
  readonly budget: SettlementPhaseBudget
  /** `AbortSignal.any([settleAbort.signal, cancel])`: aborted on expiry, upstream cancellation, or phase end. */
  readonly signal: AbortSignal
  /** Rejects with {@link ProveSettlementPhaseEndedError} on expiry / cancellation; never settles once disarmed. */
  readonly ended: Promise<never>
  /** Phase end: clears the budget timer, unlinks the cancellation, and aborts every straggler settlement send. */
  disarm(): void
}

/** `min(timeoutMs, barrierHoldRemainingMs)` over the round's held leases (`nowMs` on the barrier's monotonic clock). */
export function settlementPhaseBudget(
  timeoutMs: number,
  holds: readonly SettlementHoldRead[],
  nowMs: number,
): SettlementPhaseBudget {
  let holdRemainingMs = Number.POSITIVE_INFINITY
  for (const hold of holds) {
    switch (hold.kind) {
      case 'holding':
        holdRemainingMs = Math.min(holdRemainingMs, Math.max(0, hold.deadlineMs - nowMs))
        break
      case 'not_holding':
        return { kind: 'hold_lost', reason: `round lease ${hold.state}, exclusive hold gone` }
      case 'unreadable':
        return { kind: 'hold_lost', reason: `round lease deadline unreadable (${hold.code})` }
      default:
        return assertNever(hold, 'SettlementHoldRead')
    }
  }
  if (holdRemainingMs < timeoutMs)
    return { kind: 'barrier_hold', budgetMs: Math.floor(holdRemainingMs) }
  return { kind: 'operator_timeout', budgetMs: timeoutMs }
}

/**
 * Arm the settlement phase clock: budget {@link settlementPhaseBudget}, one linked abort signal over the phase's own
 * `settleAbort` and the run's upstream `cancel` (`null`: the round has none). A lost hold or an already-cancelled run
 * arms an already-ended clock (settlement never starts).
 */
export function armSettlementClock(opts: {
  /** The runtime the held leases' deadlines were read on. */
  readonly runtime: HostRuntime
  readonly timeoutMs: number
  readonly holds: readonly SettlementHoldRead[]
  readonly cancel: AbortSignal | null
  readonly onCounter: Counter
}): SettlementClock {
  const { runtime } = opts
  const armedAt = runtime.monotonicNow()
  const budget = settlementPhaseBudget(opts.timeoutMs, opts.holds, armedAt)
  const { cancel, onCounter } = opts
  onCounter?.('coding_prove.settlement_clock.armed')
  onCounter?.(`coding_prove.settlement_clock.budget.${budget.kind}`)
  const settleAbort = new AbortController()
  const signal = cancel ? AbortSignal.any([settleAbort.signal, cancel]) : settleAbort.signal
  if (budget.kind !== 'hold_lost')
    phaseDeadlines.set(signal, { runtime, atMs: armedAt + budget.budgetMs })
  let timer: HostTimer | undefined
  let disarmed = false
  let endWith: (end: SettlementPhaseEnd) => void = () => undefined
  const ended = new Promise<never>((_resolve, reject) => {
    endWith = end => {
      if (disarmed) return
      disarmed = true
      timer?.dispose()
      cancel?.removeEventListener('abort', onCancel)
      onCounter?.(`coding_prove.settlement_clock.${end}`)
      // Rejected BEFORE the abort: the phase's race observes the typed end, never a straggler's abort error.
      reject(new ProveSettlementPhaseEndedError(end, budget))
      settleAbort.abort(new Error(`host settlement phase ${end}`))
    }
  })
  // Observed by the phase's race; a clock disarmed first never rejects.
  ended.catch(() => undefined)
  const onCancel = (): void => endWith('cancelled')
  if (cancel?.aborted) endWith('cancelled')
  else if (budget.kind === 'hold_lost') endWith('hold_lost')
  else {
    cancel?.addEventListener('abort', onCancel, { once: true })
    timer = runtime.schedule(budget.budgetMs, () => endWith('deadline'), 'ref')
  }
  return {
    budget,
    signal,
    ended,
    disarm: () => {
      if (!disarmed) {
        disarmed = true
        timer?.dispose()
        cancel?.removeEventListener('abort', onCancel)
      }
      if (!settleAbort.signal.aborted) settleAbort.abort(new Error('host settlement phase ended'))
    },
  }
}

function describeBudget(budget: SettlementPhaseBudget): string {
  return budget.kind === 'hold_lost' ? budget.reason : `${budget.kind} budget ${budget.budgetMs}ms`
}
