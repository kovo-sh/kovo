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
 * proof rounds (`observe()`) are in flight, the abort waits for them to settle, at most `runSettleGraceMs` past the
 * deadline itself: the deadline sits one reserve inside the outer hard stop and the grace is half of it, so a trip that
 * fires late (a blocked event loop) spends its grace instead of moving the settle past the hard stop. Every other
 * trip (operator cancel, failure) aborts the controller at once, also inside that grace.
 *
 * Teardown is `dispose()`: it clears the timer and aborts the controller WITHOUT a trip, so a run that ended on its own
 * records no spurious `coding_swarm.stop_gate.*` counter (the retired `run_end` trip).
 */
import { runSettleGraceMs } from '../../core/budgets/run-safety-budgets-deadline.ts'
import type { HostRuntime, HostTimer } from '../../core/fx/host-runtime.ts'
import type { PersonaAuthHealthEvent } from '../../boundary/transport/persona-auth-custody.ts'
import type {
  KovoEngineConfig,
  KovoScanRuntime,
  TerminalDisposition,
} from '../../core/ports/kovo-scan-runtime.ts'
import {
  renderPersonaAuth401Counts,
  seededSessionLiveness,
  type PersonaSendTally,
} from './persona-auth-401-rate.ts'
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
 * the proof rounds in flight, inside a bounded grace, then cancels; `abort` cancels it at once.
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
    case 'persona_auth_unhealthy_preflight':
    case 'worker_failed':
    case 'root_failed':
    case 'engine_error':
      return 'abort'
    default:
      return assertNever(trip, 'RunStopTrip')
  }
}

export class RunStopGate {
  readonly controller = new AbortController()
  /** The run's first trip (its recorded stop reason); `null` while the gate is open or after a plain `dispose()`. */
  first: RunStopTrip | null = null
  private readonly rt: KovoScanRuntime
  private readonly cfg: KovoEngineConfig
  private readonly budget: OperatorBudget
  private readonly runtime: HostRuntime
  /** The deadline timer; once the deadline tripped, the settle-grace timer. */
  private timer: HostTimer | null = null
  private deadlinePassed = false
  private activeProofs = 0
  private readonly settleGraceMs: number

  constructor(rt: KovoScanRuntime, cfg: KovoEngineConfig) {
    this.rt = rt
    this.cfg = cfg
    this.budget = operatorBudgetOf(cfg)
    this.runtime = rt.hostRuntime
    // Sized from the window left at the start, never more than the grace the run's whole duration would give.
    const deadline = this.deadlineMs()
    this.settleGraceMs = deadline === null ? 0 : runSettleGraceMs(deadline - this.runtime.wallNow())
    this.armDeadline()
  }
  get signal(): AbortSignal {
    return this.controller.signal
  }
  /**
   * Trip the gate: the first trip is counted (`coding_swarm.stop_gate.<trip>`) and is the run's stop reason. A later
   * aborting trip (the deadline behind a spent budget) still cancels what the first one left draining.
   */
  stop(reason: RunStopTrip): false {
    if (this.first === null) {
      this.first = reason
      this.rt.telemetry.recordCounter(`${STOP_GATE_TRIPPED_COUNTER_PREFIX}${reason}`)
    }
    const effect = tripEffect(reason)
    switch (effect) {
      case 'drain':
        break
      case 'settle':
        this.settleProofs()
        break
      case 'abort':
        this.abort(reason)
        break
      default:
        assertNever(effect, 'RunStopTrip effect')
    }
    return false
  }
  /** `rt` whose real proof rounds the deadline waits for, and whose script rounds it no longer admits once passed. */
  observe<R extends KovoScanRuntime>(rt: R): R {
    const { kernel: k } = rt
    const kernel: KovoScanRuntime['kernel'] = {
      ...k,
      runExploreScript: async input => {
        this.assertRoundAdmitted()
        return k.runExploreScript(input)
      },
      runProofScript: async input => {
        if (input.dryRun === true) return k.runProofScript(input) // static preflight, not a round
        this.assertRoundAdmitted()
        this.activeProofs += 1
        try {
          return await k.runProofScript(input)
        } finally {
          this.activeProofs -= 1
          // Next timer turn: the caller books the outcome (board, ledger) before the abort reaches it.
          if (this.deadlinePassed && this.activeProofs === 0 && !this.signal.aborted)
            this.abortAfter(0, 'proofs_settled')
        }
      },
    }
    return { ...rt, kernel }
  }
  private assertRoundAdmitted(): void {
    if (!this.deadlinePassed) return
    this.rt.telemetry.recordCounter('coding_swarm.deadline_settle.round_refused')
    throw new Error('the run deadline passed: no new round may start')
  }
  /** The deadline passed: abort now, or once the proof rounds in flight settled (at most the grace past the deadline). */
  private settleProofs(): void {
    if (this.deadlinePassed || this.signal.aborted) return
    this.deadlinePassed = true
    const graceMs = this.settleGraceLeftMs()
    if (this.activeProofs === 0 || graceMs === 0) return this.abort('deadline')
    this.rt.telemetry.recordCounter('coding_swarm.deadline_settle.deferred', this.activeProofs)
    this.abortAfter(graceMs, 'grace_expired')
  }
  /** What is left of the grace now: it ends `settleGraceMs` past the live deadline, however late the trip fired. */
  private settleGraceLeftMs(): number {
    const deadline = this.deadlineMs()
    if (deadline === null) return 0
    const leftMs = deadline + this.settleGraceMs - this.runtime.wallNow()
    return Math.min(this.settleGraceMs, Math.max(0, leftMs))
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
    if (!this.signal.aborted)
      this.controller.abort(new Error(`coding-swarm-coordinator stopped: ${why}`))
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
  /** `open()` as a pure read: the same refusal, but it never trips the gate (a session's explore-row admission). */
  admits(): boolean {
    return this.refusal() === null
  }
  /** Why new work is refused now (`closed`: already tripped or aborted), `null` while admitted. Pure. */
  private refusal(): 'closed' | 'usd_budget' | 'deadline' | null {
    if (this.first !== null || this.signal.aborted) return 'closed'
    if (!this.withinBudget()) return 'usd_budget'
    const deadline = this.deadlineMs()
    return deadline !== null && this.runtime.wallNow() >= deadline ? 'deadline' : null
  }
  /** The live deadline (`cfg.deadlineMs` moves with every credited provider stall); `null` without one. */
  private deadlineMs(): number | null {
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
    case 'persona_auth_unhealthy_preflight':
    case 'worker_failed':
    case 'root_failed':
    case 'engine_error':
      return 'inconclusive'
    default:
      return assertNever(trip, 'RunStopTrip')
  }
}

/** How the body ended when no gate tripped (`agentic === null`: the Root never ran). */
function bodyStopReason(
  failed: boolean,
  agentic: { readonly rootExit: MinimalWorkerStopReason | null } | null,
): SwarmBodyStopReason {
  if (failed) return 'engine_error'
  if (agentic === null) return 'floor_complete'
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

/**
 * The `$0` seeded-session preflight verdict, read after the floor and before the Root's Turn 0:
 *   - `custody_degraded` (primary): the broker's persona custody reports EVERY host-attested authenticated persona
 *     `degraded` (its known-good liveness endpoint rejects the credential and nothing healed it);
 *   - `floor_401`: Residual Heuristic (Debt) — every authenticated persona that sent during the floor was answered 401
 *     on every send (`seededSessionLiveness`). Deletion condition: migrate the tampered-cookie fixture and personas to
 *     broker custody `degraded`, then delete `seededSessionLiveness`.
 */
export type PersonaAuthPreflight =
  | { readonly kind: 'healthy' }
  | { readonly kind: 'custody_degraded'; readonly personas: readonly string[] }
  | { readonly kind: 'floor_401'; readonly seeded: readonly PersonaSendTally[] }

export interface PersonaAuthPreflightInput {
  /** Host-attested authenticated persona ids (roster order). */
  readonly authenticated: readonly string[]
  /** Each persona's latest custody health (the broker's run-keyed feed). */
  readonly health: ReadonlyMap<string, PersonaAuthHealthEvent['kind']>
  /** The floor's authenticated-persona send tallies. */
  readonly seeded: readonly PersonaSendTally[]
}

export function personaAuthPreflight(i: PersonaAuthPreflightInput): PersonaAuthPreflight {
  const { authenticated, health } = i
  if (authenticated.length > 0 && authenticated.every(p => health.get(p) === 'degraded'))
    return { kind: 'custody_degraded', personas: authenticated }
  if (seededSessionLiveness(i.seeded) === 'dead') return { kind: 'floor_401', seeded: i.seeded }
  return { kind: 'healthy' }
}

const PERSONA_PREFLIGHT = 'PERSONA_AUTH_UNHEALTHY_PREFLIGHT'

/** The run failure of an unhealthy preflight (`null` when healthy); no LLM turn ran, so it costs `$0.00`. */
export function personaAuthPreflightError(p: PersonaAuthPreflight): Error | null {
  switch (p.kind) {
    case 'healthy':
      return null
    case 'custody_degraded':
      return new Error(`${PERSONA_PREFLIGHT}: custody_degraded=${p.personas.join(',')} ($0.00 LLM)`)
    case 'floor_401':
      return new Error(`${PERSONA_PREFLIGHT}:${renderPersonaAuth401Counts(p.seeded)} ($0.00 LLM)`)
    default:
      return assertNever(p, 'PersonaAuthPreflight')
  }
}
