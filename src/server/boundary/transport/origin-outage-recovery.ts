/**
 * Reflex #19: a prove hop that meets a transient target restart — the run's origin breaker OPEN (the broker refused
 * pre-wire, zero bytes left) or a connect refusal (the restarting target's listener is down) — waits out the recovery
 * window and re-admits, the same pacing the prove host applies to a `BrokerThrottled` deferral, never an immediate
 * `BROKER_CIRCUIT_OPEN` / `ECONNREFUSED` round failure.
 *
 *   - transient: an ORIGIN-scoped `BrokerCircuitOpen` the broker raised with `wire: 'unsent'` (admission refused the
 *     exchange before its first dispatch; half-open after its exponential cooldown) or a timeout quarantine
 *     (`HostNotAsked`, refused before the send) of an origin that answered earlier in the run (`hasAnswered`). A
 *     quarantined origin that never answered (a dead host / tarpit, e.g. an inherited Phase-0 dead-host verdict) is no
 *     restart: it fails fast with zero network, never re-dialled after its cooldown. An open tripped by this
 *     exchange's own response / wire error, or raised on a later redirect / re-auth hop, is `wire: 'sent'`: the
 *     target may already have acted, so it propagates untouched (never a silent second write). A route-scoped open is that route's own 5xx circuit (never
 *     an origin restart) and a throttle is the prove host's own pacing: both propagate untouched too.
 *   - terminal: a spent wire budget (`recovery: 'terminal'`) never reopens this run, so it fails at once, never waited.
 *   - socket loss (`socketLossOf`: the raw transport `code`, never message text): only a connect refusal
 *     (`unconnected`: zero bytes left) is re-admitted, and only for a single-hop request ({@link ResendScope}). A
 *     mid-flight reset / broken pipe reached the target (it may have acted, whatever the method: a GET can write, and
 *     a host settlement replay is never silently doubled), and a redirect-following exchange's loss may come from a
 *     later hop: both propagate, their verdict transport-indeterminate, never an obligation attempt
 *     (`reachedNoProveRound`). The one exception is {@link resendingExploreReset}: an explore round's `GET` / `HEAD`,
 *     which no kernel judges, is re-sent once after an `ECONNRESET`.
 *   - an origin open the broker tripped on a connect refusal carries that refusal as its `cause`: a single-hop
 *     request re-admits it like the bare refusal (zero bytes of its only hop left), even though the broker calls
 *     every open that a dispatched hop trips `sent`.
 *   - bounded, ONE shared window: while the run's origin-liveness monitor holds the live target SUSPECT (its
 *     `OriginRecoveryGate`), every send waiting for it waits on that one recovery window (re-sent the moment it recovers,
 *     failing fast once it is lost) instead of racing its own deadline; otherwise the waits share the registered
 *     origin restart grace (`resolveOriginRestartGraceMs`), polled at the breaker's first backoff. The caller's abort
 *     signal (the round deadline / the run stop) ends a wait at once. Past the window the last refusal propagates
 *     unchanged (fail closed).
 *
 * A pre-wire or connect refusal wrote nothing and consumed no custody stamp, so re-admitting the same request is exact.
 */
import { quiesceLaneOf } from './broker-origin-quiesce.ts'
import { BrokerCircuitOpen, BrokerThrottled } from './broker-types.ts'
import type { HostNotAsked } from './origin-budget-breaker.ts'
import { originRecoveryGates, type OriginRecoveryPhase } from './run-keyed-feed.ts'
import { type HostRuntime, liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { isErr, tryResultAsync } from '../../core/fx/result.ts'
import {
  type BrokerCircuitOutcome,
  readCircuitOutcome,
} from '../../core/coverage/broker-circuit-outcome.ts'
import { errorCodeOf, socketLossOf } from '../../core/coverage/prove-outcome-classifier.ts'
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import type { HopCustody } from '../../core/ports/kovo-scan-runtime-http.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { resolveOriginRestartGraceMs } from '../../run-safety-budgets.ts'
import { TARGET_LOAD_POLICY_DEFAULTS } from '../../target-load-policy.ts'

/** The recovery window: total wait (`graceMs`) and the poll interval between re-admissions (`pollMs`). */
export interface OriginRecoveryPolicy {
  readonly graceMs: number
  readonly pollMs: number
  readonly now: () => number
  /** Injectable poll wait (rejects on `signal` abort); default: the live runtime's. */
  readonly sleep?: (ms: number, signal: AbortSignal) => Promise<void>
  /** The live target's phase on its run's shared recovery gate; absent: a lab copy's send, or no monitor to follow. */
  readonly phase?: () => OriginRecoveryPhase
}

const LIVE: OriginRecoveryPhase = { kind: 'live' }

/** Where a send goes: `origin` itself, or (`forkDial`) the lab copy that serves it. */
type RecoveringHop = Parameters<typeof quiesceLaneOf>[0]

/**
 * Run `runId`'s registered policy per send (resolved once, now): the origin restart grace, polled at the breaker's first
 * backoff. A send to the live target follows the run's shared origin recovery gate (whose monitor window is the one scaled
 * by the target's measured cold boot); a lab copy's send never does, since the gate knows nothing of the copy.
 */
export function resolveOriginRecoveryPolicies(
  runId: string,
  runtime: HostRuntime,
): (hop: RecoveringHop) => OriginRecoveryPolicy {
  const graceMs = resolveOriginRestartGraceMs()
  return hop => ({
    graceMs,
    pollMs: TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffBaseMs,
    now: runtime.monotonicNow,
    sleep: runtime.sleep,
    ...(quiesceLaneOf(hop) === hop.origin
      ? { phase: () => originRecoveryGates.get(runId)?.phase(hop.origin) ?? LIVE }
      : {}),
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

/** The facts of a hop that decide whether a reset may be re-sent. */
export interface ResetHop {
  readonly method: string
  readonly hopCustody: HopCustody
}

/**
 * `send`, re-sent ONE time over all its calls when an explore round's bodiless read (`GET` / `HEAD`) dies on an
 * `ECONNRESET` (a target dropping a kept-alive socket). A mutating verb may have acted, and a proof hop
 * (`isolated_prove`) is evidence the kernel counts, so neither is ever re-sent; `onResend` fires before the second send.
 */
export function resendingExploreReset<T>(
  send: () => Promise<T>,
  hop: ResetHop,
  signal: AbortSignal | undefined,
  onResend: () => void,
): () => Promise<T> {
  if (hop.hopCustody === 'isolated_prove' || !isBodilessReadMethod(hop.method)) return send
  let resent = false
  return async () => {
    try {
      return await send()
    } catch (err) {
      if (resent || signal?.aborted === true || errorCodeOf(err) !== 'ECONNRESET') throw err
      resent = true
      onResend()
      return await send()
    }
  }
}

/**
 * The typed outcome of the broker's open circuit (`null`: `err` is none). It stays `in_flight_or_sent` once any hop of its
 * exchange was dispatched.
 */
function circuitOutcomeOf(err: unknown): BrokerCircuitOutcome | null {
  if (!(err instanceof BrokerCircuitOpen)) return null
  return { scope: err.scope, sentState: err.wire === 'unsent' ? 'unsent' : 'in_flight_or_sent' }
}

/** The open circuit an address Kovo did not ask stands for; `null`: there is none, the address cannot be read. */
export function circuitOfNotAsked(why: HostNotAsked): BrokerCircuitOutcome | null {
  switch (why.kind) {
    case 'quarantined':
    case 'untracked':
      return { scope: 'origin', sentState: 'unsent' }
    case 'unreadable':
      return null
    default:
      return assertNever(why, 'HostNotAsked')
  }
}

/** The first open circuit on `err` or its `cause` chain: the broker's own, or the `circuit` a seam refusal names. */
export function brokerCircuitOutcomeIn(err: unknown): BrokerCircuitOutcome | null {
  const seen = new Set<unknown>()
  for (let cur: unknown = err; cur !== null && typeof cur === 'object' && !seen.has(cur);) {
    const { circuit, cause } = cur as { circuit?: unknown; cause?: unknown }
    const outcome = circuitOutcomeOf(cur) ?? readCircuitOutcome(circuit)
    if (outcome !== null) return outcome
    seen.add(cur)
    cur = cause
  }
  return null
}

/** A pre-wire origin outage the breaker half-opens on its own: worth waiting out. */
export function isTransientOriginOpen(err: unknown): boolean {
  if (err instanceof BrokerCircuitOpen && err.recovery === 'terminal') return false
  const outcome = circuitOutcomeOf(err)
  return outcome?.scope === 'origin' && outcome.sentState === 'unsent'
}

/** Whether an address Kovo did not ask may answer soon: it did earlier in this run. One that never did is a dead host. */
function mayAnswerAgain(why: HostNotAsked): boolean {
  switch (why.kind) {
    case 'quarantined':
      return why.hasAnswered
    case 'untracked':
    case 'unreadable':
      return false
    default:
      return assertNever(why, 'HostNotAsked')
  }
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

/**
 * `send()`, re-admitted while it fails on a transient origin outage (within `scope`), until it answers, fails
 * otherwise, the shared recovery window lapses, or `signal` aborts (the last failure then propagates). `onWait` fires
 * once per wait with the failure it waits out. `notAskedOf` names the address a settled send did not ask (`null`: it did).
 */
export async function sendThroughOriginRecovery<T>(
  send: () => Promise<T>,
  scope: ResendScope,
  signal: AbortSignal,
  policy: OriginRecoveryPolicy,
  onWait: (err: unknown) => void,
  notAskedOf: (sent: T) => HostNotAsked | null,
): Promise<T> {
  const sleep = policy.sleep ?? liveHostRuntime.sleep
  let deadline: number | null = null
  for (;;) {
    let outage: unknown
    let giveUp: () => T
    try {
      const sent = await send()
      const notAsked = notAskedOf(sent)
      if (notAsked === null || !mayAnswerAgain(notAsked) || signal.aborted) return sent
      outage = notAsked
      giveUp = () => sent
    } catch (err) {
      if (!isTransientOriginOutage(err, scope) || signal.aborted) throw err
      outage = err
      giveUp = () => {
        throw err
      }
    }
    const phase = policy.phase?.() ?? LIVE
    if (phase.kind === 'lost') return giveUp()
    if (phase.kind === 'suspect') {
      // The run's ONE recovery window decides: re-send once it recovered (a fresh window), else fail closed.
      onWait(outage)
      if ((await awaitSettled(phase.settled, signal)) !== 'recovered') return giveUp()
      deadline = null
      continue
    }
    const now = policy.now()
    deadline ??= now + policy.graceMs
    const left = deadline - now
    if (left <= 0) return giveUp()
    onWait(outage)
    const pause = Math.min(policy.pollMs, left)
    const waited = await tryResultAsync(
      () => sleep(pause, signal),
      () => 'wait_ended' as const,
    )
    if (isErr(waited)) return giveUp()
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
