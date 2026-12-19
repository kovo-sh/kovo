/**
 * Reflex #19: a prove hop that meets a transient target restart — the run's origin breaker OPEN (the broker refused
 * pre-wire, zero bytes left) or a connect refusal (the restarting target's listener is down) — waits out the recovery
 * window and re-admits, the same pacing the prove host applies to a `BrokerThrottled` deferral, never an immediate
 * `BROKER_CIRCUIT_OPEN` / `ECONNREFUSED` round failure.
 *
 *   - transient: an ORIGIN-scoped `BrokerCircuitOpen` the broker raised with `wire: 'unsent'` (admission refused the
 *     exchange before its first dispatch; half-open after its exponential cooldown) or a timeout quarantine
 *     (`HostQuarantinedError`, refused before `send`) of an origin that answered earlier in the run (`provenLive`). A
 *     quarantined origin that never answered (a dead host / tarpit, e.g. an inherited Phase-0 dead-host verdict) is no
 *     restart: it fails fast with zero network, never re-dialled after its cooldown. An open tripped by this
 *     exchange's own response / wire error, or raised on a later redirect / re-auth hop, is `wire: 'sent'`: the
 *     target may already have acted, so it propagates untouched (never a silent second write). A route-scoped open is that route's own 5xx circuit (never
 *     an origin restart) and a throttle is the prove host's own pacing: both propagate untouched too.
 *   - socket loss (`socketLossOf`: the raw transport `code`, never message text): only a connect refusal
 *     (`unconnected`: zero bytes left) is re-admitted, and only for a single-hop request ({@link ResendScope}). A
 *     mid-flight reset / broken pipe reached the target (it may have acted, whatever the method: a GET can write, and
 *     a host settlement replay is never silently doubled), and a redirect-following exchange's loss may come from a
 *     later hop: both propagate, their verdict transport-indeterminate, never an obligation attempt
 *     (`reachedNoProveRound`).
 *   - an origin open the broker tripped on a connect refusal carries that refusal as its `cause`: a single-hop
 *     request re-admits it like the bare refusal (zero bytes of its only hop left), even though the exchange pipeline
 *     stamps every open it propagates from a dispatched hop `sent`.
 *   - bounded, ONE shared window: while the run's origin-liveness monitor holds the origin SUSPECT (its
 *     `OriginRecoveryGate`), every waiting send waits on that one recovery window (re-sent the moment it recovers,
 *     failing fast once it is lost) instead of racing its own deadline; otherwise the waits share the registered
 *     origin restart grace (`resolveOriginRestartGraceMs`), polled at the breaker's first backoff. The caller's abort
 *     signal (the round deadline / the run stop) ends a wait at once. Past the window the last refusal propagates
 *     unchanged (fail closed).
 *
 * A pre-wire or connect refusal wrote nothing and consumed no custody stamp, so re-admitting the same request is exact.
 */
import { setTimeout as delay } from 'node:timers/promises'
import { BrokerCircuitOpen, BrokerThrottled } from '../../boundary/transport/broker-types.ts'
import { HostQuarantinedError } from '../../boundary/transport/origin-budget-breaker.ts'
import {
  originRecoveryGates,
  type OriginRecoveryPhase,
} from '../../boundary/transport/run-keyed-feed.ts'
import { socketLossOf } from '../../core/coverage/prove-outcome-classifier.ts'
import { resolveOriginRestartGraceMs } from '../../run-safety-budgets.ts'
import { TARGET_LOAD_POLICY_DEFAULTS } from '../../target-load-policy.ts'

/** The recovery window: total wait (`graceMs`) and the poll interval between re-admissions (`pollMs`). */
export interface OriginRecoveryPolicy {
  readonly graceMs: number
  readonly pollMs: number
  readonly now: () => number
  /** Injectable poll wait (rejects on `signal` abort); default: a real timer. */
  readonly sleep?: (ms: number, signal: AbortSignal) => Promise<void>
  /** The send origin's phase on its run's shared recovery gate; absent: no run-scoped liveness monitor to follow. */
  readonly phase?: () => OriginRecoveryPhase
}

const LIVE: OriginRecoveryPhase = { kind: 'live' }

/**
 * Run `runId`'s registered policy per send origin (resolved once, now): the origin restart grace, polled at the
 * breaker's first backoff, coordinated through the run's shared origin recovery gate (whose monitor window is the one
 * scaled by the target's measured cold boot).
 */
export function resolveOriginRecoveryPolicies(
  runId: string,
): (origin: string) => OriginRecoveryPolicy {
  const graceMs = resolveOriginRestartGraceMs()
  return origin => ({
    graceMs,
    pollMs: TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffBaseMs,
    now: Date.now,
    phase: () => originRecoveryGates.get(runId)?.phase(origin) ?? LIVE,
  })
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
  if (err instanceof HostQuarantinedError) return err.provenLive
  return err instanceof BrokerCircuitOpen && err.scope === 'origin' && err.wire === 'unsent'
}

/**
 * A transient origin open, or a connect refusal `scope` lets this request re-send: the bare refusal, or the
 * origin-scoped open the broker tripped on it (its `cause`).
 */
function isTransientOriginOutage(err: unknown, scope: ResendScope): boolean {
  if (isTransientOriginOpen(err)) return true
  if (scope === 'unsent' || err instanceof BrokerThrottled) return false
  if (err instanceof BrokerCircuitOpen && err.scope !== 'origin') return false
  return socketLossOf(err) === 'unconnected'
}

const realSleep = (ms: number, signal: AbortSignal): Promise<void> =>
  delay(ms, undefined, { signal })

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
  const sleep = policy.sleep ?? realSleep
  let deadline: number | null = null
  for (;;) {
    try {
      return await send()
    } catch (err) {
      if (!isTransientOriginOutage(err, scope) || signal.aborted) throw err
      const phase = policy.phase?.() ?? LIVE
      if (phase.kind === 'lost') throw err
      if (phase.kind === 'suspect') {
        // The run's ONE recovery window decides: re-send once it recovered (a fresh window), else fail closed.
        onWait(err)
        if ((await awaitSettled(phase.settled, signal)) !== 'recovered') throw err
        deadline = null
        continue
      }
      const now = policy.now()
      deadline ??= now + policy.graceMs
      const left = deadline - now
      if (left <= 0) throw err
      onWait(err)
      await sleep(Math.min(policy.pollMs, left), signal).catch(() => {
        throw err
      })
    }
  }
}

/** The gate's settlement, or `aborted` as soon as the caller's signal aborts. */
function awaitSettled(
  settled: Promise<'recovered' | 'lost' | 'aborted'>,
  signal: AbortSignal,
): Promise<'recovered' | 'lost' | 'aborted'> {
  if (signal.aborted) return Promise.resolve('aborted')
  return new Promise(resolve => {
    const onAbort = () => resolve('aborted')
    signal.addEventListener('abort', onAbort, { once: true })
    void settled.then(outcome => {
      signal.removeEventListener('abort', onAbort)
      resolve(outcome)
    })
  })
}
