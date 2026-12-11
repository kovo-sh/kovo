/**
 * Reflex #19: a prove hop that meets the run's origin breaker OPEN (a transient target restart: the broker refused
 * pre-wire, zero bytes left) waits out the breaker's recovery window and re-admits, the same pacing the prove host
 * applies to a `BrokerThrottled` deferral — never an immediate `BROKER_CIRCUIT_OPEN` round failure.
 *
 *   - transient: an ORIGIN-scoped `BrokerCircuitOpen` the broker raised with `wire: 'unsent'` (admission refused the
 *     exchange before its first dispatch; half-open after its exponential cooldown) or a timeout quarantine
 *     (`HostQuarantinedError`, refused before `send`). An open tripped by this exchange's own response / wire error,
 *     or raised on a later redirect / re-auth hop, is `wire: 'sent'`: the target may already have acted, so it
 *     propagates untouched (never a silent second write). A route-scoped open is that route's own 5xx circuit (never
 *     an origin restart) and a throttle is the prove host's own pacing: both propagate untouched too.
 *   - bounded: the waits share ONE window, the registered origin restart grace (`resolveOriginRestartGraceMs`, the
 *     origin-liveness budget), polled at the breaker's first backoff; the round's abort signal (its deadline / the
 *     run stop) ends a wait at once. Past the window the last refusal propagates unchanged (fail closed).
 *
 * A pre-wire refusal consumed no custody stamp and wrote nothing, so re-admitting the same request is exact.
 */
import { setTimeout as delay } from 'node:timers/promises'
import { BrokerCircuitOpen, BrokerThrottled } from '../../boundary/transport/broker-types.ts'
import { HostQuarantinedError } from '../../boundary/transport/origin-budget-breaker.ts'
import { resolveOriginRestartGraceMs } from '../../run-safety-budgets.ts'
import { TARGET_LOAD_POLICY_DEFAULTS } from '../../target-load-policy.ts'

/** The recovery window: total wait (`graceMs`) and the poll interval between re-admissions (`pollMs`). */
export interface OriginRecoveryPolicy {
  readonly graceMs: number
  readonly pollMs: number
  readonly now: () => number
}

/** The registered policy: origin restart grace, polled at the breaker's first backoff. */
export function resolveOriginRecoveryPolicy(): OriginRecoveryPolicy {
  return {
    graceMs: resolveOriginRestartGraceMs(),
    pollMs: TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffBaseMs,
    now: Date.now,
  }
}

/** A pre-wire origin outage the breaker half-opens on its own: worth waiting out. */
export function isTransientOriginOpen(err: unknown): boolean {
  if (err instanceof BrokerThrottled) return false
  if (err instanceof HostQuarantinedError) return true
  return err instanceof BrokerCircuitOpen && err.scope === 'origin' && err.wire === 'unsent'
}

/**
 * `send()`, re-admitted while it fails on a transient origin open, until it answers, fails otherwise, the shared
 * recovery window lapses, or `signal` aborts (the last refusal then propagates). `onWait` fires once per wait.
 */
export async function sendThroughOriginRecovery<T>(
  send: () => Promise<T>,
  signal: AbortSignal,
  policy: OriginRecoveryPolicy,
  onWait: () => void,
): Promise<T> {
  let deadline: number | null = null
  for (;;) {
    try {
      return await send()
    } catch (err) {
      if (!isTransientOriginOpen(err)) throw err
      const now = policy.now()
      deadline ??= now + policy.graceMs
      const left = deadline - now
      if (left <= 0 || signal.aborted) throw err
      onWait()
      await delay(Math.min(policy.pollMs, left), undefined, { signal }).catch(() => {
        throw err
      })
    }
  }
}
