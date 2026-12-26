/**
 * One fork checkout as a typed outcome (`layer: verify`): `forked`, `unforkable` (the target's `S_0` attestation says it
 * can never fork) or `failed` (this checkout broke, which proves nothing about the target). Only a
 * `PermanentlyUnforkableWitness` may put twins or a guarded principal write on the live target, never the reason a
 * checkout was refused with; every `failed` checkout fails closed.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { PermanentlyUnforkableWitness } from '../../core/ports/target-forkability.ts'
import { assertInvariant, InvariantViolationError } from '../../core/fx/assert-invariant.ts'
import { redact } from '../../redact.ts'
import { maskDsnUserinfo, maskSqlLiterals } from '../../runtime/lab/log-sanitizer.ts'
import { forkErrorText } from './prove-explore-fork-warm.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type {
  ForkCheckoutPurpose,
  FreshForkUniverse,
  ProveForkRefusal,
  ProveForkUniverse,
} from './prove-host-ports.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'

/** Live counter prefix (`.checked_out` / `.unavailable` / `.checkout_retried`). */
export const FORK_COUNTER = 'coding_prove.fork'

/**
 * One checkout's outcome; a `reason` is already redacted ({@link redactedForkReason}). The lab answers only with a fresh
 * fork; a round's ledger may also hold an explore round's warm one (`ForkCheckout<ProveForkUniverse>`).
 */
export type ForkCheckout<F extends ProveForkUniverse = FreshForkUniverse> =
  | { readonly kind: 'forked'; readonly fork: F; readonly s0Epoch: RuntimeForkDial['s0Epoch'] }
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

/**
 * The attested `S_0` the run's forks are clones of; `null` when the attestation cannot be read now. A served fork proves
 * it was frozen before, so the read starts nothing.
 */
export async function s0EpochOf(
  { forkUniverse: universe, onCounter }: Pick<ProveHostCore, 'forkUniverse' | 'onCounter'>,
  signal: AbortSignal,
): Promise<RuntimeForkDial['s0Epoch']> {
  if (universe.kind !== 'bound') return null
  try {
    const reading = await universe.port.forkability(signal)
    if (reading.kind === 'attested' && reading.value.kind === 'forkable')
      return reading.value.s0Epoch
  } catch {
    // The fork itself is served and isolated: only what its siblings taught about its sessions is unknown.
  }
  onCounter?.(`${FORK_COUNTER}.s0_epoch_unread`)
  return null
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
 * Run `work` with the round clock paused (`holdForForkWait`): a cold freeze + container start, or the vitality read and
 * teardown of an idle fork, is host wait, not script time, so it never aborts the round as `sandbox_timeout`.
 */
export async function heldForForkWait<T>(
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
 * Whether the run's target is PROVEN able to fork: it served a fork, or its attestation says `forkable`. The converse of
 * {@link targetIsForkable}: an unsettled or failed reading proves nothing, so it answers `false`.
 */
export async function targetProvenForkable(
  core: ForkCheckoutCore,
  state: Pick<RoundState, 'signal' | 'clock'>,
): Promise<boolean> {
  if (hasServedFork(core)) return true
  const universe = core.forkUniverse
  if (universe.kind !== 'bound') return false
  const signal = effectiveRoundSignal(state.signal)
  try {
    const reading = await heldForForkWait(core, state, () => universe.port.forkability(signal))
    return reading.kind === 'attested' && reading.value.kind === 'forkable'
  } catch {
    core.onCounter?.(`${FORK_COUNTER}.forkability_unread`)
    return false
  }
}

/**
 * Whether a refusal may pass on its own, so a second checkout can answer differently. A standing topology fact or a
 * disposed run answers the same every time.
 */
function refusalMayPass(reason: ProveForkRefusal): boolean {
  switch (reason) {
    case 'fork_engine_locality_unattested':
    case 'fork_mounts_unattested':
    case 'fork_primary_drifted':
    case 'template_retargeting':
    case 'fork_peers_unattested':
    case 'fork_volume_clone_failed':
    case 'db_discovery_incomplete':
    case 'db_sibling_discovery_gap':
    case 'not_started':
      return true
    case 'run_disposed':
    case 'run_has_no_lab':
    case 'engine_unforkable':
    case 'no_lab_db':
    case 'db_connections_ambiguous':
    case 'db_env_unrewritable':
    case 'live_mount_shared':
    case 'sqlite_tmpfs_unshareable':
    case 'sqlite_root_owned':
    case 'attach_network_ambiguous':
    case 'fork_peers_unreachable':
      return false
    default:
      return assertNever(reason, 'ProveForkRefusal')
  }
}

/** One checkout attempt: its outcome, and for a `failed` one whether the fault may pass on its own. */
type CheckoutAttempt =
  | { readonly kind: 'settled'; readonly checkout: ForkCheckout }
  | { readonly kind: 'transient'; readonly checkout: Extract<ForkCheckout, { kind: 'failed' }> }

const settledAs = (checkout: ForkCheckout): CheckoutAttempt => ({ kind: 'settled', checkout })

/** Ask the universe for one fork. A thrown launch is `transient` unless the checkout's own `signal` ended it. */
async function attemptCheckout(
  core: ForkCheckoutCore,
  signal: AbortSignal,
  purpose: ForkCheckoutPurpose,
): Promise<CheckoutAttempt> {
  const universe = core.forkUniverse
  try {
    if (universe.kind !== 'bound')
      return settledAs(await refusedCheckout(universe, universe.reason, signal))
    const outcome = await universe.port.fork(signal, purpose)
    if (outcome.kind !== 'forked') {
      const refused = await refusedCheckout(universe, redactedForkReason(outcome.reason), signal)
      return refused.kind === 'failed' && refusalMayPass(outcome.reason) && !signal.aborted
        ? { kind: 'transient', checkout: refused }
        : settledAs(refused)
    }
    const { fork } = outcome
    const isolated = new URL(fork.origin).origin !== new URL(core.targetOrigin).origin
    if (!isolated) await fork.dispose()
    assertInvariant(isolated, 'prove_fork.dial_isolated_from_live_target', {
      forkId: fork.forkId,
    })
    if (!isolated) return settledAs({ kind: 'failed', reason: 'fork_dials_live_target' })
    forkedUniverses.add(universe)
    return settledAs({ kind: 'forked', fork, s0Epoch: await s0EpochOf(core, signal) })
  } catch (err) {
    if (err instanceof InvariantViolationError) throw err
    const checkout = { kind: 'failed', reason: checkoutFailureReasonOf(err, signal) } as const
    const aborted = signal.aborted || (err instanceof Error && err.name === 'AbortError')
    return aborted ? settledAs(checkout) : { kind: 'transient', checkout }
  }
}

/**
 * Check out one fresh fork of `S_0` (a failed launch is `failed` with its message, never a bare throw), the round clock
 * paused while it boots ({@link heldForForkWait}); the round's own deadline bounds everything after. A fork whose dial is the live target itself isolates nothing: it is disposed and `failed` (`fork_dials_live_target`).
 * A transient failure is re-issued once under the same signal; the second answer stands (the recorded port persists each
 * attempt's own cause).
 */
export async function checkoutFork(
  core: ForkCheckoutCore,
  state: Pick<RoundState, 'signal' | 'clock' | 'explore'>,
): Promise<ForkCheckout> {
  const signal = effectiveRoundSignal(state.signal)
  const purpose = state.explore ? 'explore' : 'prove'
  return heldForForkWait(core, state, async () => {
    const first = await attemptCheckout(core, signal, purpose)
    if (first.kind === 'settled') return first.checkout
    core.onCounter?.(`${FORK_COUNTER}.checkout_retried`)
    return (await attemptCheckout(core, signal, purpose)).checkout
  })
}
