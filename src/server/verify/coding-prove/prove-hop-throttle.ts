/**
 * Broker throttle pacing of one prove-host hop (`layer: verify`), split out of `prove-host-dispatch.ts`.
 */
import { brokerThrottleOf } from '../../boundary/transport/broker-types.ts'
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { TARGET_LOAD_POLICY_DEFAULTS } from '../../target-load-policy.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { ProveRoundClock } from './prove-realm-microtasks.ts'
import { phaseRemainingMs } from './prove-settlement-clock.ts'

/**
 * A `BrokerThrottled` deferral (typically an explore burst's 429 cooldown on the origin) is
 * pacing, never a round failure: the hop waits out `retryAfterMs` (else one circuit backoff base) inside its own phase
 * deadline — `aroundWait` wraps the sleep, so an `origin_subspan` round yields its exclusive hold across it (C100 M3;
 * a quiet-window round keeps its window) — then re-admits with a fresh custody stamp. A retry window that already
 * reaches past the phase's remaining budget ({@link phaseRemainingMs}) is deferred at once (no doomed sleep): the hop surfaces the typed
 * `BROKER_THROTTLED` fact, never an untyped `transport_error` / `sandbox_timeout`. Only the in-flight `send` pauses the
 * round clock ({@link heldForHttpWait}); a throttle sleep stays charged to the round.
 *
 * A request may have left before the deferral, which then held back its redirect. Only a `GET` or `HEAD` is sent again
 * after that: any other `method` may have changed something already, so its failure is thrown as it is.
 */
export async function sendThroughThrottle<T>(
  core: ProveHostCore,
  clock: ProveRoundClock,
  signal: AbortSignal,
  method: string,
  send: () => Promise<T>,
  aroundWait: (wait: () => Promise<void>) => Promise<void>,
): Promise<T> {
  for (;;) {
    try {
      return await heldForHttpWait(core, clock, send)
    } catch (err) {
      const throttle = brokerThrottleOf(err)
      if (throttle === null) throw err
      if (throttle.wire === 'sent' && !isBodilessReadMethod(method)) throw err
      const waitMs =
        throttle.retryAfterMs > 0
          ? throttle.retryAfterMs
          : TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffBaseMs
      const remainingMs = phaseRemainingMs(clock, signal)
      if (remainingMs !== undefined && waitMs >= remainingMs) {
        core.onCounter?.('coding_prove.broker_throttled_deferred')
        throw throttle
      }
      core.onCounter?.('coding_prove.broker_throttled_wait')
      await aroundWait(() =>
        core.runtime.sleep(waitMs, signal).catch(() => {
          throw throttle
        }),
      )
    }
  }
}

/** Run one in-flight target send with the round clock paused: response latency is target time, not script time. */
async function heldForHttpWait<T>(
  core: ProveHostCore,
  clock: ProveRoundClock,
  send: () => Promise<T>,
): Promise<T> {
  const release = clock.holdForHttpWait()
  try {
    return await send()
  } finally {
    const credit = release()
    if (credit.creditedMs > 0)
      core.onCounter?.('coding_prove.http_wait_credited_ms', credit.creditedMs)
    if (credit.uncreditedMs > 0)
      core.onCounter?.('coding_prove.http_wait_credit_exhausted_ms', credit.uncreditedMs)
  }
}
