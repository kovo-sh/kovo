/**
 * Run-scoped target-origin liveness (SDK-Friction #5): fail fast on a physically dead target instead of burning the
 * run's budget proving against it, while riding out a transient target container restart.
 *
 * The availability SIGNAL is the broker's origin breaker (`broker.origin_breaker_open` on the run-keyed
 * `brokerLoadEventFeed`): it already counts gateway / edge origin-down statuses (shared `classifyTargetLoadStatus`)
 * and connection resets / refusals / timeouts against its registered `circuit5xxThreshold`, and resets
 * `consecutiveOpens` on any healthy response. A breaker that re-opens on `origin_down` after its own half-open probe
 * (`consecutiveOpens > 1`, no healthy response in between) makes the origin SUSPECT; a `throttled` (429-storm) open is
 * pacing, never liveness. The breaker's first backoff (1s) is shorter than a container restart (5-15s), so a suspect
 * origin is then actively probed (`awaitOriginRecovery`: anonymous `GET` of the target's declared health path, `/`
 * when no lab health check recorded one) for the registered restart grace (`resolveOriginRestartGraceMs`, scaled by
 * the target's measured cold boot): any non-5xx answer clears the suspicion (`origin.liveness_recovered`); no answer
 * across the whole grace window is LOSS.
 *
 * The monitor drives the run's ONE `OriginRecoveryGate` (registered under the run id): every send that meets the
 * outage waits on this single recovery window, and the run's broker closes its open breaker the moment it recovers.
 *
 * While suspect or lost, every non-confirmed prove verdict is re-labelled `reasonCode: infra_unavailable` (the kernel
 * verdict itself is untouched: it never confirms on an infra failure). On loss the engine publishes
 * `origin.liveness_lost` (counter + one host system alert to every worker) and stops the run (`origin_liveness_lost`).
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
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { resolveOriginRestartGraceMs } from '../../run-safety-budgets.ts'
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

export interface OriginLivenessMonitorDeps {
  readonly target: string
  readonly onLost: (loss: OriginLivenessLoss) => void
  readonly awaitRecovery: OriginRecoveryWatch
  readonly counter: (name: string, delta?: number) => void
}

/**
 * One target origin's liveness, folded from its run's broker load events: live -> suspect (breaker re-opened; recovery
 * probe in flight) -> live again on recovery, or lost (latched) when the grace runs out.
 */
export class OriginLivenessMonitor {
  private loss: OriginLivenessLoss | null = null
  private suspect: OriginLivenessLoss | null = null
  private readonly origin: string
  private readonly deps: OriginLivenessMonitorDeps
  private readonly disposal = new AbortController()
  /** The run's shared recovery gate this monitor drives (suspect -> recovered | lost). */
  readonly gate = new OriginRecoveryGate()

  constructor(deps: OriginLivenessMonitorDeps) {
    this.origin = new URL(deps.target).origin
    this.deps = deps
  }

  observe(event: BrokerLoadEvent): void {
    if (this.loss !== null || this.suspect !== null || this.disposal.signal.aborted) return
    if (event.kind !== 'broker.origin_breaker_open') return
    if (event.statusClass !== 'origin_down' || event.origin !== this.origin) return
    const opens = event.consecutiveOpens ?? 0
    if (opens <= 1) return // the first open may be a blip: the half-open probe decides
    const suspect = {
      origin: event.origin,
      consecutiveOpens: opens,
      status: event.status ?? null,
      reason: event.reason,
    }
    this.suspect = suspect
    this.gate.suspect(this.origin)
    this.deps.counter('origin.restart_suspected')
    this.deps.awaitRecovery(this.origin, this.disposal.signal).then(
      outcome => this.settle(suspect, outcome),
      (err: unknown) =>
        this.settle(suspect, { kind: 'unrecovered', lastError: String(err), attempts: 0 }),
    )
  }

  private settle(suspect: OriginLivenessLoss, outcome: OriginRecoveryOutcome): void {
    if (this.disposal.signal.aborted || outcome.kind === 'aborted') return
    this.suspect = null
    if (outcome.kind === 'recovered') {
      this.deps.counter('origin.liveness_recovered')
      this.gate.settle(this.origin, 'recovered')
      return
    }
    const reason = `${suspect.reason}; no answer within the restart grace (${outcome.attempts} probes, ${outcome.lastError})`
    this.loss = { ...suspect, reason }
    this.gate.settle(this.origin, 'lost')
    this.deps.onLost(this.loss)
  }

  /** Cancel an in-flight recovery probe and release the gate's waiters (the run ended); never trips afterwards. */
  dispose(): void {
    this.disposal.abort()
    this.gate.dispose()
  }

  /** A non-confirmed verdict settled while the origin is suspect or lost is infra, never a target refutation. */
  classifyProve(outcome: ProofScriptOutcome): ProofScriptOutcome {
    const loss = this.loss ?? this.suspect
    if (loss === null || outcome.confirmed || outcome.preflightRefused === true) return outcome
    const was = outcome.reasonCode ?? outcome.failedStage ?? 'rejected'
    const state =
      this.loss !== null
        ? ORIGIN_LIVENESS_LOST_STOP_REASON
        : 'origin_restart_suspected (retry once it answers)'
    const hint = `${state}: ${renderOriginLivenessLoss(loss)}; was ${was}`
    return { ...outcome, reasonCode: INFRA_UNAVAILABLE_REASON_CODE, hint }
  }
}

/** What `bindOriginLiveness` publishes into on loss (the engine's board, stop gate, failures and counter). */
export interface OriginLivenessSinks {
  readonly runId: string | undefined
  readonly target: string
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
 * Subscribe the run's target-origin monitor to its broker load-event feed and register its recovery gate (a suspect
 * origin is probed on its declared health path for the cold-boot-scaled restart grace before it counts as lost). On
 * loss: publish `origin.liveness_lost`
 * (counter + one host system alert every worker reads), record the infra failure, and stop the run. A runtime without
 * a run id has no feed (`origin.liveness_unbound`): the monitor never trips.
 */
export function bindOriginLiveness(s: OriginLivenessSinks): OriginLivenessBinding {
  const boot = originBootFactsOf(s.target)
  if (boot !== null) s.counter('origin.restart_grace_measured')
  const graceMs = resolveOriginRestartGraceMs(undefined, {
    observedColdBootMs: boot?.observedColdBootMs ?? null,
  })
  const healthPath = boot?.healthPath ?? '/'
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
  const awaitRecovery: OriginRecoveryWatch = (origin, signal) =>
    awaitOriginRecovery(`${origin}${healthPath}`, graceMs, signal)
  const monitor = new OriginLivenessMonitor({
    target: s.target,
    onLost,
    awaitRecovery,
    counter: (n, d) => s.counter(n, d),
  })
  if (s.runId === undefined) {
    s.counter('origin.liveness_unbound')
    return { monitor, unbind: () => monitor.dispose() }
  }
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
