/**
 * One fork checkout as a typed outcome (`layer: verify`): `forked`, `unforkable` (the target's `S_0` attestation says it
 * can never fork) or `failed` (this checkout broke, which proves nothing about the target). Only a
 * `PermanentlyUnforkableWitness` may put twins or a guarded principal write on the live target, never the reason a
 * checkout was refused with; every `failed` checkout fails closed.
 */
import { assertNever } from '../../../shared/run-status.ts'
import {
  entropyServes,
  type CheckedOutForkEntropy,
  type ForkNeed,
} from '../../core/ports/fork-entropy.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { PermanentlyUnforkableWitness } from '../../core/ports/target-forkability.ts'
import {
  ContractViolationError,
  defineContract,
  maskedFact,
  unreachable,
} from '../../core/contracts/index.ts'
import { redact } from '../../redact.ts'
import { FORK_CHECKOUT_BIND_RETRY_BACKOFF_MS } from '../../run-safety-budgets.ts'
import { checkPeersAttested } from '../../runtime/lab/lab-fork-contracts.ts'
import { maskDsnUserinfo, maskSqlLiterals } from '../../runtime/lab/log-sanitizer.ts'
import {
  bindFaultText,
  jitteredBackoffMs,
  loopbackBindFaultOf,
} from '../../boundary/transport/loopback-bind-fault.ts'
import type { LoopbackBindFault } from '../../boundary/transport/loopback-bind-fault.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type {
  ForkCheckoutPurpose,
  ProveForkRefusal,
  ProveForkUniverse,
} from './prove-host-ports.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'
import { forkNeedOf } from './prove-sensor-clone-reach.ts'

/** Live counter prefix (`.checked_out` / `.unavailable` / `.checkout_retried` / `.checkout_bind_refused`). */
export const FORK_COUNTER = 'coding_prove.fork'

const DIAL_ISOLATED = defineContract('verify.prove_fork.dial_isolated', 'soundness')
/** A checkout that needs an independent boot was served a template clone. */
const BOOT_INDEPENDENT = defineContract('verify.prove_fork.boot_independent', 'soundness')

/** Why a checkout served no fork; every `detail` is already redacted ({@link checkoutFailureOf}). */
export type CheckoutFailure =
  /** The lab refused it. */
  | { readonly kind: 'refused'; readonly refusal: ProveForkRefusal; readonly detail?: string }
  /** The run has no lab to ask (`universe`: its fork universe's own reason token). */
  | { readonly kind: 'no_universe'; readonly universe: string }
  /** The round or run ended first; the lab did not fail. */
  | { readonly kind: 'aborted'; readonly detail: string }
  /** The launch threw. */
  | { readonly kind: 'launch_failed'; readonly detail: string }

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
    default:
      return assertNever(failure, 'CheckoutFailure')
  }
}

/** The failure as a log line or script error names it. */
export function checkoutFailureText(failure: CheckoutFailure): string {
  switch (failure.kind) {
    case 'refused':
      return failure.detail === undefined
        ? failure.refusal
        : `${failure.refusal}: ${failure.detail}`
    case 'no_universe':
      return failure.universe
    case 'aborted':
      return `aborted: ${failure.detail}`
    case 'launch_failed':
      return `checkout failed: ${failure.detail}`
    default:
      return assertNever(failure, 'CheckoutFailure')
  }
}

/** One checkout's outcome: every served fork is fresh, explore rounds' included. */
export type ForkCheckout =
  | {
      readonly kind: 'forked'
      readonly fork: ProveForkUniverse
      readonly s0Epoch: RuntimeForkDial['s0Epoch']
    }
  | {
      readonly kind: 'unforkable'
      readonly witness: PermanentlyUnforkableWitness
      readonly failure: CheckoutFailure
    }
  | { readonly kind: 'failed'; readonly failure: CheckoutFailure }

type ForkCheckoutCore = Pick<ProveHostCore, 'forkUniverse' | 'onCounter' | 'targetOrigin'>

/** The attestation that the run's target can never fork, or null: an unattested universe or an unsettled reading is none. */
export async function unforkableWitnessOf(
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
async function s0EpochOf(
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

/** Lab text quotes container stderr and SQL answers: SQL literals and DSN userinfo go before the credential redaction. */
const redactedLabText = (text: string): string => redact(maskDsnUserinfo(maskSqlLiterals(text)))

/** A lab's refusal as its failure, the host's own `detail` kept (redacted; absent when the lab gave none). */
export function checkoutRefusalOf({
  reason: refusal,
  detail,
}: LabRefusal): Extract<CheckoutFailure, { readonly kind: 'refused' }> {
  return detail === undefined || detail === ''
    ? { kind: 'refused', refusal }
    : { kind: 'refused', refusal, detail: redactedLabText(detail) }
}

/**
 * A thrown checkout as its failure, every aggregated and chained cause in `detail`: `aborted` when the checkout's own
 * `signal` fired (its reason need not be an `AbortError`) or the error is an `AbortError`, else `launch_failed`.
 * Ambiguous lab text is over-masked ({@link redactedLabText}).
 */
export function checkoutFailureOf(
  error: unknown,
  signal: AbortSignal,
): Extract<CheckoutFailure, { readonly detail: string }> {
  const aborted = signal.aborted || (error instanceof Error && error.name === 'AbortError')
  const detail = redactedLabText(forkErrorText(error))
  return { kind: aborted ? 'aborted' : 'launch_failed', detail }
}

/** A lab's refusal as it answered, `detail` unredacted: it is compared and masked here, never shown. */
interface LabRefusal {
  readonly reason: ProveForkRefusal
  readonly detail?: string
}

/** What a run's checkouts answered so far (run-scoped: an entry dies with its run's universe object). */
interface CheckoutHistory {
  /** Whether one of them served an isolated fork. */
  served: boolean
  /** The unattested topology the latest answer was refused with; `null` once a fork or any other refusal answered. */
  unattested: LabRefusal | null
}
const checkoutHistories = new WeakMap<ProveHostCore['forkUniverse'], CheckoutHistory>()

function historyOf(universe: ProveHostCore['forkUniverse']): CheckoutHistory {
  const known = checkoutHistories.get(universe)
  if (known !== undefined) return known
  const history: CheckoutHistory = { served: false, unattested: null }
  checkoutHistories.set(universe, history)
  return history
}

/**
 * Whether the run's lab already served an isolated fork: a later `unforkable` answer never puts it on live, unless it says that
 * the run lost its copies ({@link lostItsCopies}). Race twins stay off the live target even then.
 */
export const hasServedFork = (core: Pick<ProveHostCore, 'forkUniverse'>): boolean =>
  checkoutHistories.get(core.forkUniverse)?.served === true

/** An attestation that says a target has no lab to fork it from. Of one that served forks only an installed lab is ever given it. */
const saysNoCopies = (witness: PermanentlyUnforkableWitness | null): boolean =>
  witness?.standingReason === 'run_has_no_lab'

/** Whether nothing was forked because the run has no private copies of its lab: none at all, or none any more. */
export const lostItsCopies = (checkout: ForkCheckout): boolean =>
  checkout.kind === 'unforkable' && saysNoCopies(checkout.witness)

/**
 * Run `work` with the round clock paused (`holdForForkWait`): a cold freeze + container start is host wait, not script time, so it never aborts the round as `sandbox_timeout`.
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
  const signal = effectiveRoundSignal(state.signal)
  try {
    const witness = await heldForForkWait(core, state, () =>
      unforkableWitnessOf(core.forkUniverse, signal),
    )
    return witness === null || (hasServedFork(core) && !saysNoCopies(witness))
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
 * What a second checkout can answer after a refusal: `passing`, it may differ on its own; `unattested_topology`, it
 * differs only once the host reads something else, so a repeated reading is not asked again; `standing`, a topology
 * fact, a sibling Kovo may not freeze or a disposed run answers the same every time; `unserved_need`, the lab forks, but
 * never a fork of the kind this round needs.
 */
function refusalPersistenceOf(
  reason: ProveForkRefusal,
): 'passing' | 'unattested_topology' | 'standing' | 'unserved_need' {
  switch (reason) {
    case 'fork_engine_locality_unattested':
    case 'fork_mounts_unattested':
    case 'fork_peers_unattested':
      return 'unattested_topology'
    case 'fork_primary_drifted':
    case 'template_retargeting':
    case 'fork_volume_clone_failed':
    case 'fork_helper_image_missing':
    case 'db_discovery_incomplete':
    case 'db_sibling_discovery_gap':
    case 'not_started':
    case 's0_quiesce_broken':
      return 'passing'
    case 's0_freeze_refused':
    // `S_0` is frozen once: every later fork of it differs from the live target in the same way.
    case 'fork_state_diverged':
    case 'run_disposed':
    case 'run_has_no_lab':
    case 'engine_unforkable':
    case 'db_connections_ambiguous':
    case 'db_env_unrewritable':
    case 'live_mount_shared':
    case 'sqlite_tmpfs_unshareable':
    case 'sqlite_root_owned':
    case 'attach_network_ambiguous':
    case 'fork_peers_unreachable':
      return 'standing'
    case 'cold_restart_unsupported':
      return 'unserved_need'
    default:
      return assertNever(reason, 'ProveForkRefusal')
  }
}

/**
 * Whether a checkout failed although the target may well be forkable: the host could not attest its topology, or its lab
 * serves no fork of the kind the round needs. A proof round so refused never runs live instead.
 */
export function refusalKeepsOffLive(checkout: ForkCheckout): boolean {
  if (checkout.kind !== 'failed' || checkout.failure.kind !== 'refused') return false
  const persistence = refusalPersistenceOf(checkout.failure.refusal)
  return persistence === 'unattested_topology' || persistence === 'unserved_need'
}

/**
 * Whether a `failed` refusal is worth one more checkout now. The run's latest unattested topology is remembered, so the
 * same `(reason, detail)` read again trips the breaker: that checkout stops there. Every later checkout still asks the
 * lab once, so a changed reading or a served fork closes the breaker by itself.
 */
function refusalRetries(core: ForkCheckoutCore, refusal: LabRefusal): boolean {
  const { reason, detail } = refusal
  const history = historyOf(core.forkUniverse)
  const before = history.unattested
  const persistence = refusalPersistenceOf(reason)
  history.unattested = persistence === 'unattested_topology' ? refusal : null
  switch (persistence) {
    case 'passing':
      return true
    case 'standing':
    case 'unserved_need':
      return false
    case 'unattested_topology': {
      const repeated = before?.reason === reason && before.detail === detail
      if (repeated) core.onCounter?.(`${FORK_COUNTER}.unattested_breaker.${reason}`)
      return !repeated
    }
    default:
      return assertNever(persistence, 'RefusalPersistence')
  }
}

/** One checkout attempt: its outcome, and for a `failed` one whether the fault may pass on its own. */
type CheckoutAttempt =
  | { readonly kind: 'settled'; readonly checkout: ForkCheckout }
  | { readonly kind: 'transient'; readonly checkout: Extract<ForkCheckout, { kind: 'failed' }> }
  /** The launch found no free loopback port on this host: a fault of the host's load, which a wait may clear. */
  | {
      readonly kind: 'bind_refused'
      readonly failure: Extract<CheckoutFailure, { kind: 'launch_failed' }>
      readonly fault: LoopbackBindFault
    }

const settledAs = (checkout: ForkCheckout): CheckoutAttempt => ({ kind: 'settled', checkout })

/** Refuse a served fork that breaks `contract`: the breach is recorded before the disposal, which may fail. */
async function refuseServed(
  contract: typeof DIAL_ISOLATED | typeof BOOT_INDEPENDENT,
  fork: ProveForkUniverse,
): Promise<never> {
  try {
    return unreachable(contract, { fork_id: maskedFact(fork.forkId) })
  } finally {
    await fork.dispose().catch((error: unknown) => {
      const { detail } = checkoutFailureOf(error, new AbortController().signal)
      console.warn(`[coding-prove] refused fork not disposed: ${detail}`)
    })
  }
}

/** Refuse a served fork whose dial is the live target itself: it isolates nothing, whoever asked for it. */
export async function refuseLiveDial(fork: ProveForkUniverse, targetOrigin: string): Promise<void> {
  if (new URL(fork.origin).origin === new URL(targetOrigin).origin)
    await refuseServed(DIAL_ISOLATED, fork)
}

/** Ask the universe for one fork. A thrown launch is `transient` unless the checkout's own `signal` ended it. */
async function attemptCheckout(
  core: ForkCheckoutCore,
  signal: AbortSignal,
  purpose: ForkCheckoutPurpose,
  need: ForkNeed,
): Promise<CheckoutAttempt> {
  const universe = core.forkUniverse
  try {
    if (universe.kind !== 'bound') {
      const failure = { kind: 'no_universe', universe: universe.reason } as const
      return settledAs(await refusedCheckout(universe, failure, signal))
    }
    const outcome = await universe.port.fork(signal, purpose, need)
    if (outcome.kind !== 'forked') {
      const failure = checkoutRefusalOf(outcome)
      checkPeersAttested(failure.refusal, failure.detail)
      const refused = await refusedCheckout(universe, failure, signal)
      return refused.kind === 'failed' && !signal.aborted && refusalRetries(core, outcome)
        ? { kind: 'transient', checkout: refused }
        : settledAs(refused)
    }
    const { fork } = outcome
    await refuseLiveDial(fork, core.targetOrigin)
    // The port's type already says so; a clone cast past it must still never decide a round.
    if (!entropyServes(fork.entropy, need)) return await refuseServed(BOOT_INDEPENDENT, fork)
    checkoutHistories.set(universe, { served: true, unattested: null })
    return settledAs({ kind: 'forked', fork, s0Epoch: await s0EpochOf(core, signal) })
  } catch (err) {
    if (err instanceof ContractViolationError) throw err
    const failure = checkoutFailureOf(err, signal)
    if (failure.kind === 'aborted') return settledAs({ kind: 'failed', failure })
    const fault = loopbackBindFaultOf(err)
    return fault === null
      ? { kind: 'transient', checkout: { kind: 'failed', failure } }
      : { kind: 'bind_refused', failure: { kind: 'launch_failed', detail: failure.detail }, fault }
  }
}

/**
 * Wait before the checkout after a refused bind: `null` once another may be issued, else the checkout that stands: the
 * refusal itself with its raw fields when no backoff is left, or `aborted` as soon as `signal` ends the wait.
 */
async function waitOutBindRefusal(
  { failure, fault }: Extract<CheckoutAttempt, { readonly kind: 'bind_refused' }>,
  attempts: number,
  { runtime }: RoundState['clock'],
  signal: AbortSignal,
): Promise<Extract<ForkCheckout, { readonly kind: 'failed' }> | null> {
  const backoffMs = FORK_CHECKOUT_BIND_RETRY_BACKOFF_MS[attempts - 1]
  if (backoffMs === undefined) {
    const detail = `${failure.detail} (${bindFaultText(fault)} checkout_attempts=${attempts})`
    return { kind: 'failed', failure: { kind: 'launch_failed', detail } }
  }
  try {
    await runtime.sleep(jitteredBackoffMs(backoffMs), signal)
    return null
  } catch (error) {
    return { kind: 'failed', failure: checkoutFailureOf(error, signal) }
  }
}

/**
 * Check out one fresh fork of `S_0` (a failed launch is `failed` with its message, never a bare throw), the round clock
 * paused while it boots ({@link heldForForkWait}); the round's own deadline bounds everything after. A fork whose dial is
 * the live target itself isolates nothing: it breaks a `soundness` contract, so the checkout throws and the round with it.
 * A transient failure is re-issued once under the same signal; the second answer stands (the recorded port persists each
 * attempt's own cause). A launch this host had no free loopback port for is re-issued after a backoff instead
 * ({@link waitOutBindRefusal}). An unattested topology the run already read is not re-issued ({@link refusalRetries}). The round
 * itself says what fork it needs ({@link forkNeedOf}): no caller passes it, so none can forget that Round 2, its retries
 * and its replays decide on an independent boot.
 */
export async function checkoutFork(
  core: ForkCheckoutCore,
  state: Pick<RoundState, 'signal' | 'clock' | 'explore' | 'round' | 'mints' | 'oobMints'> & {
    readonly fork: Pick<RoundState['fork'], 'boot' | 'served'>
  },
): Promise<ForkCheckout> {
  const signal = effectiveRoundSignal(state.signal)
  const purpose = state.explore ? 'explore' : 'prove'
  const need = forkNeedOf(state)
  const checkout = await heldForForkWait(core, state, async () => {
    for (let attempts = 1; ; attempts += 1) {
      const attempt = await attemptCheckout(core, signal, purpose, need)
      switch (attempt.kind) {
        case 'settled':
          return attempt.checkout
        case 'transient':
          if (attempts > 1) return attempt.checkout
          break
        case 'bind_refused': {
          core.onCounter?.(`${FORK_COUNTER}.checkout_bind_refused`)
          const waited = await waitOutBindRefusal(attempt, attempts, state.clock, signal)
          if (waited !== null) return waited
          break
        }
        default:
          return assertNever(attempt, 'CheckoutAttempt')
      }
      core.onCounter?.(`${FORK_COUNTER}.checkout_retried`)
    }
  })
  if (checkout.kind === 'forked') {
    const { entropy } = checkout.fork
    state.fork.served.push(entropy)
    if (purpose === 'prove') countServedEntropy(core, state.round, entropy)
    // No fork serves two rounds. On a host without VM snapshots each explore round so pays a boot: the run reports the
    // zero, which is what accepting that cost is read from.
    else if (entropy.kind === 'independent_boot')
      core.onCounter?.(`${FORK_COUNTER}.explore_reused`, 0)
  }
  return checkout
}

/** Which grade each proof round's forks were served at. */
function countServedEntropy(
  { onCounter }: Pick<ProveHostCore, 'onCounter'>,
  round: RoundState['round'],
  { kind }: CheckedOutForkEntropy,
): void {
  if (round === 1 && kind === 'template_clone') onCounter?.(`${FORK_COUNTER}.r1_snapshot_clone`)
  if (round === 2 && kind === 'independent_boot') onCounter?.(`${FORK_COUNTER}.r2_independent_boot`)
}

/**
 * Dispose an explore round's fork, or a proof round's probe fork at round end. A teardown failure never voids a drained round (its wire exchanges are already recorded): the
 * lab keeps the artifact it could not remove tracked for `disposeRun` / `recoverAll()` orphan reaping, so it surfaces as
 * the `coding_prove.fork.dispose_retained` counter plus a warning naming the fork and the teardown error.
 */
export async function disposeExploreFork(
  fork: Pick<ProveForkUniverse, 'forkId' | 'dispose'>,
  onCounter: ProveHostCore['onCounter'],
): Promise<void> {
  try {
    await fork.dispose()
  } catch (error) {
    onCounter?.('coding_prove.fork.dispose_retained')
    console.warn(
      `[coding-prove] round fork ${fork.forkId}: teardown left artifacts retained for orphan reaping: ` +
        forkErrorText(error),
    )
  }
}

/**
 * A fork error's full text: every member of an `AggregateError` (each names its container / volume) and its whole
 * `cause` chain (a drained standby's refill error wraps the engine's own error); a cyclic chain ends at its first repeat.
 */
function forkErrorText(error: unknown, seen: ReadonlySet<unknown> = new Set()): string {
  if (!(error instanceof Error)) return String(error)
  const chain = new Set([...seen, error])
  const textOf = (inner: unknown): string => forkErrorText(inner, chain)
  const members =
    error instanceof AggregateError
      ? ` [${error.errors
          .filter(e => !chain.has(e))
          .map(textOf)
          .join('; ')}]`
      : ''
  const { cause } = error
  const caused = cause === undefined || chain.has(cause) ? '' : ` (cause: ${textOf(cause)})`
  return `${error.message}${members}${caused}`
}
