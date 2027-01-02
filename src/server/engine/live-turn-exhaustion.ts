/**
 * The typed failure an exhausted v9 turn ends with once every routed profile failed (`serveTurn`'s tail), and the
 * outage classifier its Root / sub-worker callers isolate on. One primitive, so the driver's surfaced failure and the
 * swarm's isolation verdict can never disagree.
 *
 *   - A recoverable typed failure (`stall`, or a soft failure whose status is a failover status / a status-less
 *     transport-retryable kind) outranks a later untyped `other` (e.g. `Response incomplete: content_filter`, an
 *     untyped 400) and a later partial `context_overflow`: the turn surfaces what the caller can wait out.
 *   - A typed `context_overflow` is surfaced only when EVERY attempt overflowed (a smaller-window backup overflowing
 *     after a primary stall never resets the worker's verbatim history).
 *   - A `request_size_limit` (Kovo never sent the turn) keeps its kind and names no recovery: the driver ends the turn on
 *     it, so no later attempt hides it.
 *   - The failure carries the pool's earliest recovery (`PoolRecovery`) read off the run-shared circuit, so the Root
 *     waits for the soonest profile that can serve again instead of a fixed escalating schedule.
 */
import { failureKindPolicy, resolveStatusFailureRule } from '../runtime/llm/failure-policy.ts'
import { PoolExhaustionFailure } from '../runtime/llm/pool-hard-failures.ts'
import {
  ProviderFailureError,
  type ProviderFailureOptions,
} from '../runtime/llm/provider-core-errors.ts'
import type {
  ProviderCircuitFailureKind,
  ProviderCircuitState,
} from '../runtime/llm/provider-circuit.ts'

/**
 * Statuses where another profile may still serve the same request: every retryable `FAILURE_POLICY` status, transport
 * (`0`), account exhaustion (402) and a per-request policy rejection (403, e.g. a content filter). 400 / 401 / 404 stay
 * fatal.
 */
function isProfileFailoverStatus(status: number): boolean {
  const retryable = resolveStatusFailureRule(status)?.retryable === true
  return retryable || status === 0 || status === 402 || status === 403
}

/**
 * Upstream status of a provider outage the priority pool could not route around (`0` = status-less transport-retryable
 * kind, or a retryable `stream_drop` on a 2xx exchange: the stream failed after the status line), else `null` (fatal).
 * Typed fields only, never error messages.
 */
export function isolatableOutageStatus(error: unknown): number | null {
  if (!(error instanceof ProviderFailureError)) return null
  const status = error.status
  if (status === undefined) return failureKindPolicy(error.kind).retryable ? 0 : null
  if (isProfileFailoverStatus(status)) return status
  return error.kind === 'stream_drop' && error.retryable && status >= 200 && status < 300 ? 0 : null
}

/** When the pool can serve the failed turn again (read off the run-shared circuit when it failed). */
export type PoolRecovery =
  | { readonly kind: 'profile_recovers'; readonly inMs: number }
  /** Every non-hard-failed profile was tried and is still routable (or hard-failed): no circuit recovery to wait for. */
  | { readonly kind: 'no_cooling_profile' }

/** An exhausted turn's typed failure plus the pool's earliest recovery. */
export class PoolExhaustedProviderError extends ProviderFailureError {
  readonly recovery: PoolRecovery

  constructor(message: string, opts: ProviderFailureOptions, recovery: PoolRecovery) {
    super(message, opts)
    this.name = 'PoolExhaustedProviderError'
    this.recovery = recovery
  }
}

/** The pool recovery an error carries (`no_cooling_profile` for any error the turn driver did not exhaust). */
export function poolRecoveryOf(err: unknown): PoolRecovery {
  return err instanceof PoolExhaustedProviderError ? err.recovery : { kind: 'no_cooling_profile' }
}

/** The run-shared circuit reads the recovery needs. */
export interface PoolRecoveryCircuit {
  getProviderState(profileId: string): ProviderCircuitState
  cooldownRemainingMs(profileId: string): number
}

/**
 * Soonest recovery across the non-hard-failed `pool`: a cooling (`OPEN`) profile recovers when its cooldown ends; a
 * routable profile the turn never tried recovers now; a tried profile still routable failed for a reason no cooldown
 * clears, so it names no recovery.
 */
export function earliestPoolRecovery(
  pool: readonly { readonly id: string }[],
  circuit: PoolRecoveryCircuit,
  hardFailed: { excludes(profileId: string): boolean },
  tried: ReadonlySet<string>,
): PoolRecovery {
  let soonest = Number.POSITIVE_INFINITY
  for (const p of pool) {
    if (hardFailed.excludes(p.id)) continue
    if (circuit.getProviderState(p.id) === 'OPEN')
      soonest = Math.min(soonest, circuit.cooldownRemainingMs(p.id))
    else if (!tried.has(p.id)) soonest = 0
  }
  return Number.isFinite(soonest)
    ? { kind: 'profile_recovers', inMs: soonest }
    : { kind: 'no_cooling_profile' }
}

/** One failed attempt of the turn (the driver's per-candidate outcome). */
export interface ExhaustedAttempt {
  readonly failureKind?: ProviderCircuitFailureKind
  readonly failureMessage?: string
  readonly hard?: boolean
  readonly providerFailure?: ProviderFailureError | null
}

/** A driver-level stall abort (no typed failure attached) types as `stall`. */
function typedFailureOf(o: ExhaustedAttempt): ProviderFailureError | null {
  if (o.providerFailure) return o.providerFailure
  return o.failureKind === 'stall_timeout'
    ? new ProviderFailureError(o.failureMessage ?? 'The v9 model turn timed out.', {
        kind: 'stall',
      })
    : null
}

/** The turn's failed attempts, in order; `surfaced` names the typed failure the exhausted turn ends with. */
export class TurnExhaustion<T extends ExhaustedAttempt> {
  private lastRecoverable: ProviderFailureError | null = null
  private readonly every = new PoolExhaustionFailure<T>()
  private readonly nonOverflow = new PoolExhaustionFailure<T>()

  note(o: T): void {
    const typed = typedFailureOf(o)
    if (
      o.hard !== true &&
      typed !== null &&
      !typed.hard &&
      isolatableOutageStatus(typed) !== null
    ) {
      this.lastRecoverable = typed
    }
    this.every.note(o)
    if (o.failureKind !== 'context_overflow') this.nonOverflow.note(o)
  }

  /**
   * The latest recoverable typed failure, else the latest soft (then hard) non-overflow attempt's typed failure, else
   * (every attempt overflowed) the latest overflow; `null` = an untyped failure (the caller throws a bare `Error`).
   */
  get surfaced(): ProviderFailureError | null {
    if (this.lastRecoverable !== null) return this.lastRecoverable
    const pick = this.nonOverflow.surfaced ?? this.every.surfaced
    return pick === null ? null : typedFailureOf(pick)
  }
}

/** The exhausted turn's failure: the one that `surfaced`, under the turn's `message`, with the pool recovery. */
export function exhaustedTurnError(
  message: string,
  surfaced: ProviderFailureError,
  recovery: PoolRecovery,
): PoolExhaustedProviderError {
  const { kind, status, retryAfterMs, retryable, hard } = surfaced
  // No profile was asked, and none would take it: an untried sibling is no recovery.
  const waits: PoolRecovery =
    kind === 'request_size_limit' ? { kind: 'no_cooling_profile' } : recovery
  return new PoolExhaustedProviderError(
    message,
    {
      kind,
      ...(status !== undefined ? { status } : {}),
      ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
      retryable,
      hard,
      cause: surfaced,
    },
    waits,
  )
}
