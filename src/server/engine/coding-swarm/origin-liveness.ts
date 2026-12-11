/**
 * Run-scoped target-origin liveness (SDK-Friction #5): fail fast on a physically dead target instead of burning the
 * run's budget proving against it.
 *
 * The ONE availability authority is the broker's origin breaker (`broker.origin_breaker_open` on the run-keyed
 * `brokerLoadEventFeed`): it already counts gateway / edge origin-down statuses (shared `classifyTargetLoadStatus`)
 * and connection resets / refusals / timeouts against its registered `circuit5xxThreshold`, and resets
 * `consecutiveOpens` on any healthy response. Liveness is LOST only when the breaker re-opens on `origin_down` after
 * its own half-open probe (`consecutiveOpens > 1`, no healthy response in between): the origin stayed down across a
 * full breaker backoff, never a one-shot blip. A `throttled` (429-storm) open is pacing, never liveness.
 *
 * On loss the engine publishes `origin.liveness_lost` (counter + one host system alert to every worker), stops the run
 * (`origin_liveness_lost`) and every later non-confirmed prove verdict is re-labelled `reasonCode: infra_unavailable`
 * (the kernel verdict itself is untouched: it never confirms on an infra failure).
 */
import { brokerLoadEventFeed } from '../../boundary/transport/broker-load-feed.ts'
import type { BrokerLoadEvent } from '../../boundary/transport/broker-types.ts'
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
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

/** One target origin's liveness, folded from its run's broker load events; latches at the first loss. */
export class OriginLivenessMonitor {
  private loss: OriginLivenessLoss | null = null
  private readonly origin: string
  private readonly onLost: (loss: OriginLivenessLoss) => void

  constructor(target: string, onLost: (loss: OriginLivenessLoss) => void) {
    this.origin = new URL(target).origin
    this.onLost = onLost
  }

  observe(event: BrokerLoadEvent): void {
    if (this.loss !== null || event.kind !== 'broker.origin_breaker_open') return
    if (event.statusClass !== 'origin_down' || event.origin !== this.origin) return
    const opens = event.consecutiveOpens ?? 0
    if (opens <= 1) return // the first open may be a blip: the half-open probe decides
    const status = event.status ?? null
    this.loss = { origin: event.origin, consecutiveOpens: opens, status, reason: event.reason }
    this.onLost(this.loss)
  }

  /** A non-confirmed verdict settled after the loss is infra, never a target refutation (`infra_unavailable`). */
  classifyProve(outcome: ProofScriptOutcome): ProofScriptOutcome {
    const loss = this.loss
    if (loss === null || outcome.confirmed || outcome.preflightRefused === true) return outcome
    const was = outcome.reasonCode ?? outcome.failedStage ?? 'rejected'
    const hint = `${ORIGIN_LIVENESS_LOST_STOP_REASON}: ${renderOriginLivenessLoss(loss)}; was ${was}`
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
  /** Unsubscribe from the run's broker load-event feed (idempotent). */
  unbind(): void
}

/**
 * Subscribe the run's target-origin monitor to its broker load-event feed. On loss: publish `origin.liveness_lost`
 * (counter + one host system alert every worker reads), record the infra failure, and stop the run. A runtime without
 * a run id has no feed (`origin.liveness_unbound`): the monitor never trips.
 */
export function bindOriginLiveness(s: OriginLivenessSinks): OriginLivenessBinding {
  const monitor = new OriginLivenessMonitor(s.target, loss => {
    s.counter('origin.liveness_lost')
    s.board.postSystemAlert(
      s.hostId,
      `[origin.liveness_lost] ${renderOriginLivenessLoss(loss)}. The target is unreachable: the run stops now and ` +
        `every unconfirmed prove since is ${INFRA_UNAVAILABLE_REASON_CODE} (infra), never a target refutation.`,
    )
    s.fail(new OriginLivenessLostError(loss))
    s.stop(ORIGIN_LIVENESS_LOST_STOP_REASON)
  })
  if (s.runId === undefined) {
    s.counter('origin.liveness_unbound')
    return { monitor, unbind: () => undefined }
  }
  const unbind = brokerLoadEventFeed.subscribe(s.runId, e => monitor.observe(e))
  return { monitor, unbind }
}
