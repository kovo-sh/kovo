/**
 * Reflex #19: a prove hop that meets a transient target restart — the run's origin breaker OPEN (the broker refused
 * pre-wire, zero bytes left) or a socket loss (the restart reset / refused the connection) — waits out the recovery
 * window and re-admits, the same pacing the prove host applies to a `BrokerThrottled` deferral, never an immediate
 * `BROKER_CIRCUIT_OPEN` / `ECONNRESET` round failure.
 *
 *   - transient: an ORIGIN-scoped `BrokerCircuitOpen` the broker raised with `wire: 'unsent'` (admission refused the
 *     exchange before its first dispatch; half-open after its exponential cooldown) or a timeout quarantine
 *     (`HostQuarantinedError`, refused before `send`). An open tripped by this exchange's own response / wire error,
 *     or raised on a later redirect / re-auth hop, is `wire: 'sent'`: the target may already have acted, so it
 *     propagates untouched (never a silent second write). A route-scoped open is that route's own 5xx circuit (never
 *     an origin restart) and a throttle is the prove host's own pacing: both propagate untouched too.
 *   - socket loss (`socketLossOf`: the raw transport `code`, never message text), re-admitted only within the
 *     request's {@link ResendScope}: a connect refusal (`unconnected`: zero bytes left) for any single-hop request;
 *     a mid-flight reset / broken pipe (the target may have acted) only for a single-hop replay-safe read. A
 *     mid-flight loss on a write, or any socket loss on a redirect-following exchange (the error may come from a later
 *     hop), propagates: its verdict is transport-indeterminate and never an obligation attempt (`reachedNoProveRound`).
 *   - bounded: the waits share ONE window, the registered origin restart grace (`resolveOriginRestartGraceMs`, the
 *     origin-liveness budget), polled at the breaker's first backoff; the round's abort signal (its deadline / the
 *     run stop) ends a wait at once. Past the window the last refusal propagates unchanged (fail closed).
 *
 * A pre-wire refusal or a re-sent read consumed no custody stamp (custody is stamped on a recorded response only), so
 * re-admitting the same request is exact.
 */
import { setTimeout as delay } from 'node:timers/promises'
import { BrokerCircuitOpen, BrokerThrottled } from '../../boundary/transport/broker-types.ts'
import { HostQuarantinedError } from '../../boundary/transport/origin-budget-breaker.ts'
import { socketLossOf } from '../../core/coverage/prove-outcome-classifier.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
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
 * exchange: none), `unconnected` (a single-hop write: a connect refusal only), `replay_safe_read` (a single-hop
 * `GET` / `HEAD` / `OPTIONS`: a mid-flight reset too).
 */
export type ResendScope = 'unsent' | 'unconnected' | 'replay_safe_read'

export function resendScopeOf(method: string, followRedirects: boolean): ResendScope {
  if (followRedirects) return 'unsent'
  return isReplaySafeReadMethod(method) ? 'replay_safe_read' : 'unconnected'
}

/** A pre-wire origin outage the breaker half-opens on its own: worth waiting out. */
export function isTransientOriginOpen(err: unknown): boolean {
  if (err instanceof BrokerThrottled) return false
  if (err instanceof HostQuarantinedError) return true
  return err instanceof BrokerCircuitOpen && err.scope === 'origin' && err.wire === 'unsent'
}

/** A transient origin open, or a socket loss `scope` lets this request re-send exactly once more. */
function isTransientOriginOutage(err: unknown, scope: ResendScope): boolean {
  if (isTransientOriginOpen(err)) return true
  if (scope === 'unsent' || err instanceof BrokerCircuitOpen || err instanceof BrokerThrottled)
    return false
  const phase = socketLossOf(err)
  return phase === 'unconnected' || (phase === 'mid_flight' && scope === 'replay_safe_read')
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
