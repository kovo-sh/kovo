/**
 * Broker throttle pacing of one prove-host hop (`layer: verify`), split out of `prove-host-dispatch.ts`.
 */
import { setTimeout as delay } from 'node:timers/promises'
import { brokerThrottleOf } from '../../boundary/transport/broker-types.ts'
import { TARGET_LOAD_POLICY_DEFAULTS } from '../../target-load-policy.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { ProveRoundClock } from './prove-realm-microtasks.ts'

/**
 * A pre-wire `BrokerThrottled` deferral (zero bytes left — typically an explore burst's 429 cooldown on the origin) is
 * pacing, never a round failure: the hop waits out `retryAfterMs` (else one circuit backoff base) inside its own round
 * deadline — `aroundWait` wraps the sleep, so an `origin_subspan` round yields its exclusive hold across it (C100 M3;
 * a quiet-window round keeps its window) — then re-admits with a fresh custody stamp. A retry window that already
 * reaches past the round clock's remaining budget is deferred at once (no doomed sleep): the hop surfaces the typed
 * `BROKER_THROTTLED` fact, never an untyped `transport_error` / `sandbox_timeout`.
 */
export async function sendThroughThrottle<T>(
  core: ProveHostCore,
  clock: ProveRoundClock,
  signal: AbortSignal,
  send: () => Promise<T>,
  aroundWait: (wait: () => Promise<void>) => Promise<void>,
): Promise<T> {
  for (;;) {
    try {
      return await send()
    } catch (err) {
      const throttle = brokerThrottleOf(err)
      if (throttle === null) throw err
      const waitMs =
        throttle.retryAfterMs > 0
          ? throttle.retryAfterMs
          : TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffBaseMs
      const remainingMs = clock.drainTimeoutMs()
      if (remainingMs !== undefined && waitMs >= remainingMs) {
        core.onCounter?.('coding_prove.broker_throttled_deferred')
        throw throttle
      }
      core.onCounter?.('coding_prove.broker_throttled_wait')
      await aroundWait(() =>
        delay(waitMs, undefined, { signal }).catch(() => {
          throw throttle
        }),
      )
    }
  }
}
