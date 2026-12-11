/**
 * Reflex #19: a prove hop that meets a transient target restart — the run's origin breaker OPEN (the broker refused
 * pre-wire, zero bytes left) or a connect refusal (the restarting target's listener is down) — waits out the recovery
 * window and re-admits, the same pacing the prove host applies to a `BrokerThrottled` deferral, never an immediate
 * `BROKER_CIRCUIT_OPEN` / `ECONNREFUSED` round failure.
 *
 *   - transient: an ORIGIN-scoped `BrokerCircuitOpen` the broker raised with `wire: 'unsent'` (admission refused the
 *     exchange before its first dispatch; half-open after its exponential cooldown) or a timeout quarantine
 *     (`HostQuarantinedError`, refused before `send`). An open tripped by this exchange's own response / wire error,
 *     or raised on a later redirect / re-auth hop, is `wire: 'sent'`: the target may already have acted, so it
 *     propagates untouched (never a silent second write). A route-scoped open is that route's own 5xx circuit (never
 *     an origin restart) and a throttle is the prove host's own pacing: both propagate untouched too.
 *   - socket loss (`socketLossOf`: the raw transport `code`, never message text): only a connect refusal
 *     (`unconnected`: zero bytes left) is re-admitted, and only for a single-hop request ({@link ResendScope}). A
 *     mid-flight reset / broken pipe reached the target (it may have acted, whatever the method: a GET can write, and
 *     a host settlement replay is never silently doubled), and a redirect-following exchange's loss may come from a
 *     later hop: both propagate, their verdict transport-indeterminate, never an obligation attempt
 *     (`reachedNoProveRound`).
 *   - bounded: the waits share ONE window, the registered origin restart grace (`resolveOriginRestartGraceMs`, the
 *     origin-liveness budget), polled at the breaker's first backoff; the round's abort signal (its deadline / the
 *     run stop) ends a wait at once. Past the window the last refusal propagates unchanged (fail closed).
 *
 * A pre-wire or connect refusal wrote nothing and consumed no custody stamp, so re-admitting the same request is exact.
 */
import { setTimeout as delay } from 'node:timers/promises'
import { BrokerCircuitOpen, BrokerThrottled } from '../../boundary/transport/broker-types.ts'
import { HostQuarantinedError } from '../../boundary/transport/origin-budget-breaker.ts'
import { socketLossOf } from '../../core/coverage/prove-outcome-classifier.ts'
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

/**
 * Which socket losses a failed send may re-admit, from the request's own shape: `unsent` (a redirect-following
 * exchange: none, the loss may come from a later hop), `unconnected` (a single-hop request: a connect refusal only).
 */
export type ResendScope = 'unsent' | 'unconnected'

export function resendScopeOf(followRedirects: boolean): ResendScope {
  return followRedirects ? 'unsent' : 'unconnected'
}

/** A pre-wire origin outage the breaker half-opens on its own: worth waiting out. */
export function isTransientOriginOpen(err: unknown): boolean {
  if (err instanceof BrokerThrottled) return false
  if (err instanceof HostQuarantinedError) return true
  return err instanceof BrokerCircuitOpen && err.scope === 'origin' && err.wire === 'unsent'
}

/** A transient origin open, or a connect refusal `scope` lets this request re-send. */
function isTransientOriginOutage(err: unknown, scope: ResendScope): boolean {
  if (isTransientOriginOpen(err)) return true
  if (scope === 'unsent' || err instanceof BrokerCircuitOpen || err instanceof BrokerThrottled)
    return false
  return socketLossOf(err) === 'unconnected'
}

/**
 * `send()`, re-admitted while it fails on a transient origin outage (within `scope`), until it answers, fails
 * otherwise, the shared recovery window lapses, or `signal` aborts (the last failure then propagates). `onWait` fires
 * once per wait with the failure it waits out.
 */
export async function sendThroughOriginRecovery<T>(
  send: () => Promise<T>,
  scope: ResendScope,
  signal: AbortSignal,
  policy: OriginRecoveryPolicy,
  onWait: (err: unknown) => void,
): Promise<T> {
  let deadline: number | null = null
  for (;;) {
    try {
      return await send()
    } catch (err) {
      if (!isTransientOriginOutage(err, scope)) throw err
      const now = policy.now()
      deadline ??= now + policy.graceMs
      const left = deadline - now
      if (left <= 0 || signal.aborted) throw err
      onWait(err)
      await delay(Math.min(policy.pollMs, left), undefined, { signal }).catch(() => {
        throw err
      })
    }
  }
}
