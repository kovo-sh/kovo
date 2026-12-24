/**
 * One fork checkout as a typed outcome (`layer: verify`): `forked`, `unforkable` (the target's `S_0` attestation says it
 * can never fork) or `failed` (this checkout broke, which proves nothing about the target). Only a
 * `PermanentlyUnforkableWitness` may put twins or a guarded principal write on the live target, never the reason a
 * checkout was refused with; every `failed` checkout fails closed.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { PermanentlyUnforkableWitness } from '../../core/ports/target-forkability.ts'
import { assertInvariant, InvariantViolationError } from '../../core/fx/assert-invariant.ts'
import { redact } from '../../redact.ts'
import { maskDsnUserinfo, maskSqlLiterals } from '../../runtime/lab/log-sanitizer.ts'
import { forkErrorText } from './prove-explore-fork-warm.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { ProveForkUniverse } from './prove-host-ports.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'

/** Live counter prefix (`.checked_out` / `.unavailable` / `.sibling_checked_out` / `.replay_diverged`). */
export const FORK_COUNTER = 'coding_prove.fork'

/** One checkout's outcome; a `reason` is already redacted ({@link redactedForkReason}). */
export type ForkCheckout =
  | { readonly kind: 'forked'; readonly fork: ProveForkUniverse }
  | {
      readonly kind: 'unforkable'
      readonly witness: PermanentlyUnforkableWitness
      readonly reason: string
    }
  | { readonly kind: 'failed'; readonly reason: string }

type ForkCheckoutCore = Pick<ProveHostCore, 'forkUniverse' | 'onCounter' | 'targetOrigin'>

/** The attestation that the run's target can never fork, or null: an unattested universe or an unsettled reading is none. */
async function unforkableWitnessOf(
  universe: ProveHostCore['forkUniverse'],
  signal: AbortSignal,
): Promise<PermanentlyUnforkableWitness | null> {
  switch (universe.kind) {
    case 'unavailable':
      return null
    case 'bound':
    case 'no_lab': {
      const source = universe.kind === 'bound' ? universe.port : universe
      const reading = await source.forkability(signal)
      return reading.kind === 'attested' && reading.value.kind === 'permanently_unforkable'
        ? reading.value
        : null
    }
    default:
      return assertNever(universe, 'ProveForkUniversePort')
  }
}

/** A checkout nothing was forked for: `unforkable` on the target's own attestation alone, else `failed`. */
async function refusedCheckout(
  universe: ProveHostCore['forkUniverse'],
  reason: string,
  signal: AbortSignal,
): Promise<ForkCheckout> {
  const witness = await unforkableWitnessOf(universe, signal)
  return witness === null ? { kind: 'failed', reason } : { kind: 'unforkable', witness, reason }
}

/**
 * A checkout refusal's reason, safe for logs and script errors: lab errors quote container stderr and SQL answers, so
 * quoted SQL literals and DSN userinfo are masked before the heuristic credential redaction (ambiguity over-masks).
 */
const redactedForkReason = (reason: string): string =>
  redact(maskDsnUserinfo(maskSqlLiterals(reason)))

/**
 * The redacted reason a thrown checkout persists as: `<head>: <every aggregated and chained cause>`. The head is
 * `aborted` when the checkout's own `signal` fired (its reason need not be an `AbortError`) or the error is an
 * `AbortError`: the round or run ended, the lab did not fail. Anything else is `checkout failed`.
 */
export const checkoutFailureReasonOf = (error: unknown, signal: AbortSignal): string => {
  const aborted = signal.aborted || (error instanceof Error && error.name === 'AbortError')
  return redactedForkReason(`${aborted ? 'aborted' : 'checkout failed'}: ${forkErrorText(error)}`)
}

/** The fork universes that served an isolated fork (run-scoped: an entry dies with its run's universe object). */
const forkedUniverses = new WeakSet<ProveHostCore['forkUniverse']>()

/** Whether the run's lab already served an isolated fork: a later `unforkable` answer never puts it on live. */
export const hasServedFork = (core: Pick<ProveHostCore, 'forkUniverse'>): boolean =>
  forkedUniverses.has(core.forkUniverse)

/**
 * Run `work` with the round clock paused (`holdForForkWait`): a cold freeze + container start is host wait, not script
 * time, so it never aborts the round as `sandbox_timeout`.
 */
async function heldForForkWait<T>(
  core: Pick<ProveHostCore, 'onCounter'>,
  state: Pick<RoundState, 'clock'>,
  work: () => Promise<T>,
): Promise<T> {
  const release = state.clock.holdForForkWait()
  try {
    return await work()
  } finally {
    const credit = release()
    if (credit.creditedMs > 0)
      core.onCounter?.(`${FORK_COUNTER}.checkout_wait_credited_ms`, credit.creditedMs)
    if (credit.uncreditedMs > 0)
      core.onCounter?.(`${FORK_COUNTER}.checkout_wait_credit_exhausted_ms`, credit.uncreditedMs)
  }
}

/**
 * Whether the run's target can fork, read from its own attestation (no fork is launched to find out). Only a
 * `PermanentlyUnforkableWitness` says no: an unsettled, unavailable or failed reading counts as forkable, so a live
 * write it guards fails closed.
 */
export async function targetIsForkable(
  core: ForkCheckoutCore,
  state: Pick<RoundState, 'signal' | 'clock'>,
): Promise<boolean> {
  if (hasServedFork(core)) return true
  const signal = effectiveRoundSignal(state.signal)
  try {
    const witness = await heldForForkWait(core, state, () =>
      unforkableWitnessOf(core.forkUniverse, signal),
    )
    return witness === null
  } catch {
    core.onCounter?.(`${FORK_COUNTER}.forkability_unread`)
    return true
  }
}

/**
 * Check out one fresh fork of `S_0` (a failed launch is `failed` with its message, never a bare throw), the round clock
 * paused while it boots ({@link heldForForkWait}); the round's own deadline bounds everything after. A fork whose dial is the live target itself isolates nothing: it is disposed and `failed` (`fork_dials_live_target`).
 */
export async function checkoutFork(
  core: ForkCheckoutCore,
  state: Pick<RoundState, 'signal' | 'clock'>,
): Promise<ForkCheckout> {
  const universe = core.forkUniverse
  const signal = effectiveRoundSignal(state.signal)
  return heldForForkWait(core, state, async () => {
    try {
      if (universe.kind !== 'bound') return await refusedCheckout(universe, universe.reason, signal)
      const outcome = await universe.port.fork(signal)
      if (outcome.kind !== 'forked')
        return await refusedCheckout(universe, redactedForkReason(outcome.reason), signal)
      const { fork } = outcome
      const isolated = new URL(fork.origin).origin !== new URL(core.targetOrigin).origin
      if (!isolated) await fork.dispose()
      assertInvariant(isolated, 'prove_fork.dial_isolated_from_live_target', {
        forkId: fork.forkId,
      })
      if (!isolated) return { kind: 'failed', reason: 'fork_dials_live_target' }
      forkedUniverses.add(universe)
      return outcome
    } catch (err) {
      if (err instanceof InvariantViolationError) throw err
      return { kind: 'failed', reason: checkoutFailureReasonOf(err, signal) }
    }
  })
}
