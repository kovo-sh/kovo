/**
 * One fork checkout as a typed outcome (`layer: verify`): `forked`, `unforkable` (the target's `S_0` attestation says it
 * can never fork) or `failed` (this checkout broke, which proves nothing about the target). Only a
 * `PermanentlyUnforkableWitness` may put twins or a guarded principal write on the live target, never the reason a
 * checkout was refused with; every `failed` checkout fails closed.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { PermanentlyUnforkableWitness } from '../../core/ports/target-forkability.ts'
import {
  ContractViolationError,
  defineContract,
  maskedFact,
  unreachable,
} from '../../core/contracts/index.ts'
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

const DIAL_ISOLATED = defineContract('verify.prove_fork.dial_isolated', 'soundness')

/** Why a checkout served no fork; every `detail` is already redacted ({@link checkoutFailureOf}). */
export type CheckoutFailure =
  /** The lab refused it. */
  | { readonly kind: 'refused'; readonly refusal: ProveForkRefusal }
  /** The run has no lab to ask (`universe`: its fork universe's own reason token). */
  | { readonly kind: 'no_universe'; readonly universe: string }
  /** The round or run ended first; the lab did not fail. */
  | { readonly kind: 'aborted'; readonly detail: string }
  /** The launch threw. */
  | { readonly kind: 'launch_failed'; readonly detail: string }
  /** The fork's app process served a round before, so no proof may run on it. */
  | { readonly kind: 'heap_not_clean'; readonly heapEpoch: number }

/** The counter-safe head of a failure: one `[a-z0-9_]` token. */
export function checkoutFailureToken(failure: CheckoutFailure): string {
  switch (failure.kind) {
    case 'refused':
      return failure.refusal
    case 'no_universe':
      return failure.universe
    case 'aborted':
      return 'aborted'
    case 'launch_failed':
      return 'checkout_failed'
    case 'heap_not_clean':
      return 'fork_heap_not_clean'
    default:
      return assertNever(failure, 'CheckoutFailure')
  }
}

/** The failure as a log line or script error names it. */
export function checkoutFailureText(failure: CheckoutFailure): string {
  switch (failure.kind) {
    case 'refused':
    case 'no_universe':
      return checkoutFailureToken(failure)
    case 'aborted':
      return `aborted: ${failure.detail}`
    case 'launch_failed':
      return `checkout failed: ${failure.detail}`
    case 'heap_not_clean':
      return `fork_heap_not_clean: epoch ${failure.heapEpoch}`
    default:
      return assertNever(failure, 'CheckoutFailure')
  }
}

/**
 * One checkout's outcome. The lab answers only with a fresh fork; a round's ledger may also hold an explore round's warm
 * one (`ForkCheckout<ProveForkUniverse>`).
 */
export type ForkCheckout<F extends ProveForkUniverse = FreshForkUniverse> =
  | { readonly kind: 'forked'; readonly fork: F; readonly s0Epoch: RuntimeForkDial['s0Epoch'] }
  | {
      readonly kind: 'unforkable'
      readonly witness: PermanentlyUnforkableWitness
      readonly failure: CheckoutFailure
    }
  | { readonly kind: 'failed'; readonly failure: CheckoutFailure }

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
  failure: CheckoutFailure,
  signal: AbortSignal,
): Promise<ForkCheckout> {
  const witness = await unforkableWitnessOf(universe, signal)
  return witness === null ? { kind: 'failed', failure } : { kind: 'unforkable', witness, failure }
}

/**
 * A thrown checkout as its failure, every aggregated and chained cause in `detail`: `aborted` when the checkout's own
 * `signal` fired (its reason need not be an `AbortError`) or the error is an `AbortError`, else `launch_failed`. Lab
 * errors quote container stderr and SQL answers, so quoted SQL literals and DSN userinfo are masked before the
 * heuristic credential redaction (ambiguity over-masks).
 */
export function checkoutFailureOf(
  error: unknown,
  signal: AbortSignal,
): Extract<CheckoutFailure, { readonly detail: string }> {
  const aborted = signal.aborted || (error instanceof Error && error.name === 'AbortError')
  const detail = redact(maskDsnUserinfo(maskSqlLiterals(forkErrorText(error))))
  return { kind: aborted ? 'aborted' : 'launch_failed', detail }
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
 * Whether a refusal may pass on its own, so a second checkout can answer differently. A standing topology fact, an
 * unchanged database-less stack or a disposed run answers the same every time.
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
    case 'attach_databaseless_settled':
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

/** Refuse a served fork whose dial is the live target: the breach is recorded before the disposal, which may fail. */
async function refuseLiveDial(fork: FreshForkUniverse): Promise<never> {
  try {
    return unreachable(DIAL_ISOLATED, { fork_id: maskedFact(fork.forkId) })
  } finally {
    await fork.dispose().catch((error: unknown) => {
      const { detail } = checkoutFailureOf(error, new AbortController().signal)
      console.warn(`[coding-prove] fork on the live target not disposed: ${detail}`)
    })
  }
}

/** Ask the universe for one fork. A thrown launch is `transient` unless the checkout's own `signal` ended it. */
async function attemptCheckout(
  core: ForkCheckoutCore,
  signal: AbortSignal,
  purpose: ForkCheckoutPurpose,
): Promise<CheckoutAttempt> {
  const universe = core.forkUniverse
  try {
    if (universe.kind !== 'bound') {
      const failure = { kind: 'no_universe', universe: universe.reason } as const
      return settledAs(await refusedCheckout(universe, failure, signal))
    }
    const outcome = await universe.port.fork(signal, purpose)
    if (outcome.kind !== 'forked') {
      const { reason: refusal } = outcome
      if (refusal === 'attach_databaseless_settled')
        core.onCounter?.(`${FORK_COUNTER}.attach_databaseless_settled`)
      const refused = await refusedCheckout(universe, { kind: 'refused', refusal }, signal)
      return refused.kind === 'failed' && refusalMayPass(refusal) && !signal.aborted
        ? { kind: 'transient', checkout: refused }
        : settledAs(refused)
    }
    const { fork } = outcome
    if (new URL(fork.origin).origin === new URL(core.targetOrigin).origin)
      return await refuseLiveDial(fork)
    forkedUniverses.add(universe)
    return settledAs({ kind: 'forked', fork, s0Epoch: await s0EpochOf(core, signal) })
  } catch (err) {
    if (err instanceof ContractViolationError) throw err
    const failure = checkoutFailureOf(err, signal)
    const checkout = { kind: 'failed', failure } as const
    return failure.kind === 'aborted' ? settledAs(checkout) : { kind: 'transient', checkout }
  }
}

/**
 * Check out one fresh fork of `S_0` (a failed launch is `failed` with its message, never a bare throw), the round clock
 * paused while it boots ({@link heldForForkWait}); the round's own deadline bounds everything after. A fork whose dial is
 * the live target itself isolates nothing: it breaks a `soundness` contract, so the checkout throws and the round with it.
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
