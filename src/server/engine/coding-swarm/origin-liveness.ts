/**
 * Run-scoped target-origin liveness (SDK-Friction #5): fail fast on a physically dead target instead of burning the
 * run's budget proving against it, while riding out a transient target container restart.
 *
 * The availability SIGNAL is the broker's origin breaker (`broker.origin_breaker_open` on the run-keyed
 * `brokerLoadEventFeed`): it already counts gateway / edge origin-down statuses (shared `classifyTargetLoadStatus`)
 * and connection resets / refusals / timeouts against its registered `circuit5xxThreshold`, and resets
 * `consecutiveOpens` on any healthy response. A breaker that re-opens on `origin_down` after its own half-open probe
 * (`consecutiveOpens > 1`, no healthy response in between) makes the origin SUSPECT; a `throttled` (429-storm) open is
 * pacing, never liveness, and an open of one lab copy (`from`) says nothing about the target.
 * The breaker's first backoff (1s) is shorter than a container restart (5-15s), so a suspect
 * origin is then actively probed (`awaitOriginRecovery`: anonymous `GET` of the target's declared health path, `/`
 * when no lab health check recorded one) for the registered restart grace (`resolveOriginRestartGraceMs`, scaled by
 * the target's measured cold boot): any non-5xx answer clears the suspicion (`origin.liveness_recovered`); no answer
 * across the whole grace window is LOSS.
 *
 * The monitor drives the run's ONE `OriginRecoveryGate` (registered under the run id): every send that meets the
 * outage waits on this single recovery window, and the run's broker closes its open breaker the moment it recovers.
 *
 * Each approved origin is `live | lost` (`OriginLivenessState`, latched on loss); the in-flight probe window is the
 * gate's `suspect` phase. A multi-origin run keeps going when one origin drops (`origin.liveness_origin_lost`): only
 * when EVERY approved origin is lost does the engine publish `origin.liveness_lost` (counter + one host system alert to
 * every worker) and stop the run (`origin_liveness_lost`). While no approved origin is reachable (each suspect or
 * lost), every non-confirmed prove verdict is re-labelled `reasonCode: infra_unavailable` (the kernel verdict itself
 * is untouched: it never confirms on an infra failure).
 */
import {
  brokerLoadEventFeed,
  OriginRecoveryGate,
  originRecoveryGates,
} from '../../boundary/transport/run-keyed-feed.ts'
import type { BrokerLoadEvent } from '../../boundary/transport/broker-types.ts'
import {
  awaitOriginRecovery,
  originBootFactsOf,
  type OriginRecoveryOutcome,
} from '../../boundary/transport/origin-recovery-probe.ts'
import { toCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import type { RejectReasonCode } from '../../core/ports/reject-reason-codes.ts'
import { resolveOriginRestartGraceMs } from '../../run-safety-budgets.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { SwarmBoard } from './swarm-board.ts'

export const ORIGIN_LIVENESS_LOST_STOP_REASON = 'origin_liveness_lost'
const INFRA_UNAVAILABLE_REASON_CODE = 'infra_unavailable'

/** The broker fact that ended the target origin's liveness. */
export interface OriginLivenessLoss {
  readonly origin: string
  readonly consecutiveOpens: number
  /** The tripping status; `null` for a transport failure (refused / reset / timeout). */
  readonly status: number | null
  readonly reason: string
}

/** The run's terminal failure when its target origin died (settles the run failed, never a clean inconclusive). */
export class OriginLivenessLostError extends Error {
  readonly loss: OriginLivenessLoss
  constructor(loss: OriginLivenessLoss) {
    super(`${ORIGIN_LIVENESS_LOST_STOP_REASON}: ${renderOriginLivenessLoss(loss)}`)
    this.name = 'OriginLivenessLostError'
    this.loss = loss
  }
}

export function renderOriginLivenessLoss(loss: OriginLivenessLoss): string {
  const status = loss.status === null ? 'transport' : `HTTP ${loss.status}`
  return `${loss.origin} breaker re-opened ${loss.consecutiveOpens}x on origin_down (${status}): ${loss.reason}`
}

/** Probe a suspect origin until it answers again or its restart grace runs out (`signal`: the run ended). */
export type OriginRecoveryWatch = (
  origin: string,
  signal: AbortSignal,
) => Promise<OriginRecoveryOutcome>

/**
 * The run's approved target origin(s): one target URL, or every approved origin of a multi-origin run. Malformed or
 * opaque-origin entries fail fast at construction (a monitor never silently watches fewer origins than declared).
 */
export type OriginLivenessTargets = string | readonly string[]

export interface OriginLivenessMonitorDeps {
  readonly target: OriginLivenessTargets
  readonly onLost: (loss: OriginLivenessLoss) => void
  readonly awaitRecovery: OriginRecoveryWatch
  readonly counter: (name: string, delta?: number) => void
}

/** One approved origin's latched liveness (a recovery probe in flight is the gate's `suspect` phase, not a state). */
export type OriginLivenessState =
  | { readonly kind: 'live' }
  | { readonly kind: 'lost'; readonly loss: OriginLivenessLoss }

const LIVE: OriginLivenessState = Object.freeze({ kind: 'live' })

function approvedOriginsOf(target: OriginLivenessTargets): readonly CanonicalOrigin[] {
  const raw = typeof target === 'string' ? [target] : target
  const origins = raw.map(entry => {
    const origin = toCanonicalOrigin(entry)
    if (origin === null)
      throw new Error(`origin liveness: not an http(s)/ws(s) target origin: ${entry}`)
    return origin
  })
  if (origins.length === 0)
    throw new Error('origin liveness: a run needs at least one approved target origin')
  return [...new Set(origins)]
}

/**
 * The run's approved origins' liveness, folded from its broker load events: each origin is `live` until a breaker
 * re-open's recovery probe (the gate's `suspect` window) runs out its grace, then `lost` (latched). The run is lost
 * (`onLost`, once) only when EVERY approved origin is lost: a multi-origin run keeps proving against the live ones.
 */
export class OriginLivenessMonitor {
  private readonly states = new Map<CanonicalOrigin, OriginLivenessState>()
  /** The breaker fact behind each in-flight recovery probe (dropped when the probe settles). */
  private readonly probing = new Map<CanonicalOrigin, OriginLivenessLoss>()
  private runLost = false
  private readonly deps: OriginLivenessMonitorDeps
  private readonly disposal = new AbortController()
  /** The run's shared recovery gate this monitor drives (suspect -> recovered | lost), keyed per origin. */
  readonly gate = new OriginRecoveryGate()

  constructor(deps: OriginLivenessMonitorDeps) {
    for (const origin of approvedOriginsOf(deps.target)) this.states.set(origin, LIVE)
    this.deps = deps
  }

  observe(event: BrokerLoadEvent): void {
    if (this.runLost || this.disposal.signal.aborted) return
    if (event.kind !== 'broker.origin_breaker_open' || event.statusClass !== 'origin_down') return
    if (event.from !== 'live_target') return // one lab copy is down, not the target
    const origin = toCanonicalOrigin(event.origin)
    if (origin === null || this.states.get(origin)?.kind !== 'live' || this.probing.has(origin))
      return
    const opens = event.consecutiveOpens ?? 0
    if (opens <= 1) return // the first open may be a blip: the half-open probe decides
    const suspect: OriginLivenessLoss = {
      origin: event.origin,
      consecutiveOpens: opens,
      status: event.status ?? null,
      reason: event.reason,
    }
    this.probing.set(origin, suspect)
    this.gate.suspect(origin)
    this.deps.counter('origin.restart_suspected')
    this.deps.awaitRecovery(origin, this.disposal.signal).then(
      outcome => this.settle(origin, suspect, outcome),
      (err: unknown) =>
        this.settle(origin, suspect, { kind: 'unrecovered', lastError: String(err), attempts: 0 }),
    )
  }

  private settle(
    origin: CanonicalOrigin,
    suspect: OriginLivenessLoss,
    outcome: OriginRecoveryOutcome,
  ): void {
    if (this.disposal.signal.aborted) return
    switch (outcome.kind) {
      case 'aborted':
        return
      case 'recovered':
        this.probing.delete(origin)
        this.deps.counter('origin.liveness_recovered')
        this.gate.settle(origin, 'recovered')
        return
      case 'unrecovered': {
        this.probing.delete(origin)
        const reason = `${suspect.reason}; no answer within the restart grace (${outcome.attempts} probes, ${outcome.lastError})`
        const loss = { ...suspect, reason }
        this.states.set(origin, { kind: 'lost', loss })
        this.gate.settle(origin, 'lost')
        if ([...this.states.values()].some(s => s.kind === 'live')) {
          this.deps.counter('origin.liveness_origin_lost')
          return
        }
        this.runLost = true
        this.deps.onLost(loss)
        return
      }
      default:
        return assertNever(outcome, 'origin recovery outcome')
    }
  }

  /** Cancel every in-flight recovery probe and release the gate's waiters (the run ended); never trips afterwards. */
  dispose(): void {
    this.disposal.abort()
    this.probing.clear()
    this.gate.dispose()
  }

  /**
   * A non-confirmed verdict settled while the run's only reachable origins are suspect or lost is infra, never a
   * target refutation. Untouched: a round that ran on lab copies alone, and any verdict while an approved origin is live
   * and not being probed.
   */
  classifyProve(outcome: ProofScriptOutcome): ProofScriptOutcome {
    if (outcome.confirmed || outcome.preflightRefused === true || outcome.copiesOnly === true)
      return outcome
    let lost: OriginLivenessLoss | null = null
    let suspect: OriginLivenessLoss | null = null
    for (const [origin, state] of this.states) {
      const probe = this.probing.get(origin)
      if (state.kind === 'lost') lost = state.loss
      else if (probe === undefined) return outcome
      else suspect = probe
    }
    const loss = this.runLost ? lost : (suspect ?? lost)
    if (loss === null) return outcome
    const was = outcome.reasonCode ?? outcome.failedStage ?? 'rejected'
    const state = this.runLost
      ? ORIGIN_LIVENESS_LOST_STOP_REASON
      : 'origin_restart_suspected (retry once it answers)'
    const infra = `${state}: ${renderOriginLivenessLoss(loss)}; was ${was}`
    // The round's own diagnosis stays readable under the infra relabel.
    const hint = outcome.hint === undefined ? infra : `${infra}\n${outcome.hint}`
    const reasonCode = INFRA_UNAVAILABLE_REASON_CODE satisfies RejectReasonCode
    return { ...outcome, reasonCode, hint }
  }
}

/** What `bindOriginLiveness` publishes into on loss (the engine's board, stop gate, failures and counter). */
export interface OriginLivenessSinks {
  readonly runId: string
  readonly target: OriginLivenessTargets
  readonly board: SwarmBoard
  readonly hostId: string
  /** Stop the run now (aborts the Root and every sub-worker at once). */
  stop(reason: string): void
  /** Record the run's terminal infra failure. */
  fail(err: OriginLivenessLostError): void
  counter(name: string, delta?: number): void
}

export interface OriginLivenessBinding {
  readonly monitor: OriginLivenessMonitor
  /** Unsubscribe from the run's broker load-event feed, unregister its gate, cancel any recovery probe (idempotent). */
  unbind(): void
}

/**
 * Subscribe the run's approved-origin monitor to its broker load-event feed and register its recovery gate (a suspect
 * origin is probed on its declared health path for the cold-boot-scaled restart grace before it counts as lost). When
 * every approved origin is lost: publish `origin.liveness_lost` (counter + one host system alert every worker reads),
 * record the infra failure, and stop the run.
 */
export function bindOriginLiveness(s: OriginLivenessSinks): OriginLivenessBinding {
  // Each approved origin is probed on its own declared health path for its own cold-boot-scaled restart grace.
  const recovery = new Map<string, { readonly url: string; readonly graceMs: number }>()
  for (const origin of approvedOriginsOf(s.target)) {
    const boot = originBootFactsOf(origin)
    if (boot !== null) s.counter('origin.restart_grace_measured')
    const graceMs = resolveOriginRestartGraceMs(undefined, {
      observedColdBootMs: boot?.observedColdBootMs ?? null,
    })
    recovery.set(origin, { url: `${origin}${boot?.healthPath ?? '/'}`, graceMs })
  }
  const onLost = (loss: OriginLivenessLoss): void => {
    s.counter('origin.liveness_lost')
    s.board.postSystemAlert(
      s.hostId,
      `[origin.liveness_lost] ${renderOriginLivenessLoss(loss)}. The target is unreachable: the run stops now and ` +
        `every unconfirmed prove since is ${INFRA_UNAVAILABLE_REASON_CODE} (infra), never a target refutation.`,
    )
    s.fail(new OriginLivenessLostError(loss))
    s.stop(ORIGIN_LIVENESS_LOST_STOP_REASON)
  }
  const awaitRecovery: OriginRecoveryWatch = (origin, signal) => {
    const plan = recovery.get(origin)
    if (plan === undefined)
      return Promise.reject(new Error(`origin liveness: ${origin} is not an approved origin`))
    return awaitOriginRecovery(plan.url, plan.graceMs, signal)
  }
  const monitor = new OriginLivenessMonitor({
    target: s.target,
    onLost,
    awaitRecovery,
    counter: (n, d) => s.counter(n, d),
  })
  const unsubscribe = brokerLoadEventFeed.subscribe(s.runId, e => monitor.observe(e))
  const unregister = originRecoveryGates.register(s.runId, monitor.gate)
  return {
    monitor,
    unbind: () => {
      unsubscribe()
      unregister()
      monitor.dispose()
    },
  }
}
