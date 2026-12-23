/**
 * One fork checkout as a typed outcome (`layer: verify`): `forked`, `unforkable` (the lab's own standing answer that this
 * target has no fork) or `failed` (this checkout broke, which proves nothing about the target). Only `unforkable` may
 * put twins or a guarded principal write on the live target; every `failed` checkout fails closed.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { assertInvariant, InvariantViolationError } from '../../core/fx/assert-invariant.ts'
import { redact } from '../../redact.ts'
import { maskDsnUserinfo, maskSqlLiterals } from '../../runtime/lab/log-sanitizer.ts'
import { disposeExploreFork, forkErrorText } from './prove-explore-fork-warm.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { ProveForkRefusal, ProveForkUniverse } from './prove-host-ports.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'

/** Live counter prefix (`.checked_out` / `.unavailable` / `.sibling_checked_out` / `.replay_diverged`). */
export const FORK_COUNTER = 'coding_prove.fork'

/** One checkout's outcome; a `reason` is already redacted ({@link redactedForkReason}). */
export type ForkCheckout =
  | { readonly kind: 'forked'; readonly fork: ProveForkUniverse }
  | { readonly kind: 'unforkable'; readonly reason: string }
  | { readonly kind: 'failed'; readonly reason: string }

type ForkCheckoutCore = Pick<ProveHostCore, 'forkUniverse' | 'onCounter' | 'targetOrigin'>

/**
 * What a lab refusal says about the target. `unforkable`: its engine, topology or DB binding has no fork, so every
 * checkout answers the same. `failed`: this checkout met a clone, pool, peer, disposal or listing fault.
 */
function refusalKindOf(reason: ProveForkRefusal): 'unforkable' | 'failed' {
  switch (reason) {
    case 'engine_unforkable':
    // The run's own binding (a remote target), or a host-native / several-project origin the engine attested at `S_0`.
    case 'run_has_no_lab':
    case 'attach_target_unresolvable':
    case 'no_lab_db':
    case 'db_connections_ambiguous':
    case 'db_env_unrewritable':
    case 'live_mount_shared':
    case 'sqlite_tmpfs_unshareable':
    case 'sqlite_root_owned':
    case 'attach_network_ambiguous':
    // An ordinary multi-service stack: its compose siblings are the target's own topology.
    case 'fork_peers_unreachable':
      return 'unforkable'
    // The engine did not answer, or the stack is moving (a patch swap, a recreated primary, a one-off container).
    case 'fork_engine_locality_unattested':
    case 'fork_mounts_unattested':
    case 'fork_primary_drifted':
    case 'template_retargeting':
    // A peer the engine did not attest, or a peer set that changed under the fork: the next checkout may differ.
    case 'fork_peers_unattested':
    case 'fork_volume_clone_failed':
    case 'pool_exhausted':
    case 'run_disposed':
    case 'disposed':
    case 'not_started':
    case 'db_discovery_incomplete':
    case 'db_sibling_discovery_gap':
      return 'failed'
    default:
      return assertNever(reason, 'ProveForkRefusal')
  }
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
 * Whether the run's target can fork: it already did, or a trial checkout (disposed at once) serves one. Only the lab's
 * own `unforkable` answer says no; a failed or aborted checkout counts as forkable, so a live write it guards fails closed.
 */
export async function targetIsForkable(
  core: ForkCheckoutCore,
  state: Pick<RoundState, 'signal' | 'clock'>,
): Promise<boolean> {
  if (hasServedFork(core)) return true
  const trial = await checkoutFork(core, state)
  switch (trial.kind) {
    case 'unforkable':
      return false
    case 'failed':
      return true
    case 'forked':
      await disposeExploreFork(trial.fork, core.onCounter)
      return true
    default:
      return assertNever(trial, 'ForkCheckout')
  }
}

/**
 * Check out one fresh fork of `S_0` (a failed launch is `failed` with its message, never a bare throw). The round
 * clock is paused while the fork boots (`holdForForkWait`): a cold freeze + container start is host wait, not script
 * time, so it never aborts the round as `sandbox_timeout`; the round's own deadline bounds everything after. A fork whose
 * dial is the live target itself isolates nothing: it is disposed and `failed` (`fork_dials_live_target`).
 */
export async function checkoutFork(
  core: ForkCheckoutCore,
  state: Pick<RoundState, 'signal' | 'clock'>,
): Promise<ForkCheckout> {
  const universe = core.forkUniverse
  if (universe.kind === 'unavailable') return { kind: 'unforkable', reason: universe.reason }
  const signal = effectiveRoundSignal(state.signal)
  const release = state.clock.holdForForkWait()
  try {
    const outcome = await universe.port.fork(signal)
    if (outcome.kind !== 'forked')
      return { kind: refusalKindOf(outcome.reason), reason: redactedForkReason(outcome.reason) }
    const { fork } = outcome
    const isolated = new URL(fork.origin).origin !== new URL(core.targetOrigin).origin
    if (!isolated) await fork.dispose()
    assertInvariant(isolated, 'prove_fork.dial_isolated_from_live_target', { forkId: fork.forkId })
    if (!isolated) return { kind: 'failed', reason: 'fork_dials_live_target' }
    forkedUniverses.add(universe)
    return outcome
  } catch (err) {
    if (err instanceof InvariantViolationError) throw err
    return { kind: 'failed', reason: checkoutFailureReasonOf(err, signal) }
  } finally {
    const credit = release()
    if (credit.creditedMs > 0)
      core.onCounter?.(`${FORK_COUNTER}.checkout_wait_credited_ms`, credit.creditedMs)
    if (credit.uncreditedMs > 0)
      core.onCounter?.(`${FORK_COUNTER}.checkout_wait_credit_exhausted_ms`, credit.uncreditedMs)
  }
}
