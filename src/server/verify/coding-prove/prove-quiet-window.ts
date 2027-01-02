/**
 * Quiet-window custody of the proof rounds whose kernel verdict reads the run fact log's origin quiesce window (the
 * `tenancy` and `intra_tenant_rbac` settlements, incl. the C59 `self_role_grant` / `resource_scoped_rbac` sub-oracles
 * that route through `intra_tenant_rbac`; {@link roundQuiesceWindowOf}), plus the `anti_abuse_parity` burst, whose
 * settlement rejects ANY foreign target-origin exchange inside its burst -> control span ({@link quietWindowHoldOf}):
 *
 * - Round open: such a round arms its exclusive lease on the target origin and takes it on its FIRST target-origin
 *   hop, before that hop reaches the wire (C96 M3 SC-1) — a standard `exclusive_prove` hold (foreign mutations wait,
 *   foreign reads pass) for a mutation-epoch window, an `exclusive_burst` hold (every foreign exchange waits) for the
 *   burst window — so no setup exchange (the owner seed, a second principal's setup) reaches the wire outside the
 *   hold, and a script that crashes before any traffic never queues on the barrier. Every later hop of the round on that origin
 *   re-enters the same hold (`roundQuiesceLeaseOf`); round end releases it after settlement, under the barrier's
 *   registered `ORIGIN_QUIESCE_HOLD_MAX_MS` revocation ceiling.
 * - Settlement: a window that still settles `foreign_mutations_in_window` (a sibling worker's mutation racing the lease
 *   boundary) rejects the round. It is run once more, under a fresh lease, only when every writer is a recorded request
 *   of another worker (`prove-window-race.ts`).
 * - Burst replay: a settlement that rejected over an exchange inside its burst window ({@link burstContaminatedBy}) is
 *   replayed ONCE under an `exclusive_burst` hold when another worker's traffic really overlapped the round. The first
 *   attempt never pays for that stricter hold, so no oracle name decides who gets it.
 * - Restore custody (C59): a self-grant round whose post-write read of `G` was served (confirmed or not) leaves the
 *   principal's privilege epoch open until the round's own `afterEach` restore ran. The host re-probes `G` and the
 *   principal's self read LAST in the cleanup phase, still under the round's exclusive lease; a principal `G` no longer
 *   denies, or whose session the restore killed, is quarantined on the origin (the run's prior-run grant veto every
 *   later C59 settlement is fed, and the denial witnesses every RBAC settlement drops), keyed by its C50 anchor. The
 *   epoch ledger itself lives in `prove-origin-state-epoch.ts` (`OriginStateEpochLedger`).
 */
import {
  noTurnText,
  type QuiesceHoldKind,
} from '../../boundary/transport/origin-quiesce-barrier.ts'
import { assertNever } from '../../run-status.ts'
import type { IsolationClaim } from './oracle-spec-row-helpers.ts'
import type { ProveHostCore, RoundQuiesceHold } from './prove-host-core.ts'
import type { ProveCanaryMint } from './support/prove-exchange-custody-leaves.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import {
  onForksOnly,
  originDispatchLedgerOf,
  type UnrecordedDispatch,
} from './prove-origin-dispatch-ledger.ts'
import {
  NO_SIGN_IN_CREDIT,
  proveOriginQuiesceWindow,
  quiesceWindowReject,
  roundQuiesceScopeOf,
  type ProveQuiesceWindow,
} from './prove-prior-run-grants.ts'
import { isNonMutatingHop } from './graphql-read-wire-attestation.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import { isCreditedSignIn, type RoundSignInCredit } from './prove-sign-in-credit.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import { noteWindowRace } from './prove-window-race.ts'

/**
 * The quiet-window hold a proof round of `oracle` takes at round open (`null`: none; unroutable oracles never do):
 * the route row's declared `quiet_window` isolation ({@link IsolationClaim}; e.g. the mutation-epoch window
 * settlements an `exclusive_prove` hold, the anti-abuse burst an all-traffic `exclusive_burst` hold).
 */
export function quietWindowHoldOf(oracle: string): QuiesceHoldKind | null {
  const claim = isolationClaimOf(oracle)
  return claim.kind === 'quiet_window' ? claim.hold : null
}

/** One hop's host plant provenance (computed from host mint / jar state at admission, never model-supplied). */
export type HopPlantProvenance =
  /** A host sign-in hop into a round-private fresh jar generation (`user.loginAs` external flow). */
  | { readonly kind: 'fresh_jar_generation' }
  /** The hop addresses only round-planted host-minted canary keys, or is a fresh victim-canary plant write. */
  | { readonly kind: 'planted_twin_key' }
  | { readonly kind: 'unplanted' }

/** A hop with no host plant provenance (`kovo.ws` conversations, `kovo.browser` subrequests, unplanted `kovo.http`). */
export const UNPLANTED_HOP: HopPlantProvenance = Object.freeze({ kind: 'unplanted' })
/** A host sign-in hop into a round-private fresh jar generation (`user.loginAs`'s external flow sends). */
export const FRESH_JAR_GENERATION_HOP: HopPlantProvenance = Object.freeze({
  kind: 'fresh_jar_generation',
})
const PLANTED_TWIN_KEY_HOP: HopPlantProvenance = Object.freeze({ kind: 'planted_twin_key' })

/**
 * A `kovo.http` hop's host plant provenance from the host mint handles it carries: `planted_twin_key` when its URL
 * addresses at least one handle and EVERY one is a host-minted canary of this round already planted by a 2xx owner
 * write (`attributeCanaryMints` stamped `mintedInExchangeId`), or when it is a fresh plant write — no URL handle, and
 * every handle it carries (>= 1) is a still-unplanted `victimCanary` (it can only create round-private state). Any
 * other hop is `unplanted`.
 */
export function hopPlantOf(
  canaries: readonly Pick<ProveCanaryMint, 'handle' | 'kind' | 'mintedInExchangeId'>[],
  urlHandles: ReadonlySet<string>,
  usedHandles: ReadonlySet<string>,
): HopPlantProvenance {
  const canaryOf = (handle: string) => canaries.find(c => c.handle === handle)
  const planted = (handle: string) => canaryOf(handle)?.mintedInExchangeId !== undefined
  const freshVictim = (handle: string) => {
    const canary = canaryOf(handle)
    return canary?.kind === 'victimCanary' && canary.mintedInExchangeId === undefined
  }
  const witnessed =
    urlHandles.size > 0
      ? [...urlHandles].every(planted)
      : usedHandles.size > 0 && [...usedHandles].every(freshVictim)
  return witnessed ? PLANTED_TWIN_KEY_HOP : UNPLANTED_HOP
}

/**
 * The closed host-computed isolation of one round hop ({@link hostIsolationOf}): the three lock-free witnesses ride
 * the broker's per-hop lease (`hop_lease`, zero exclusive hold); `quiet_window` holds the round's armed window
 * (whole round, the kernel reads it); `origin_subspan` holds a standard `exclusive_prove` lease (foreign reads pass)
 * from its first hop until the round settles, yielded across throttle sleeps and `afterEach` cleanups.
 */
export type IsolationWitness =
  | { readonly kind: 'token_unique' }
  | { readonly kind: 'twin_key_isolated' }
  | { readonly kind: 'fresh_jar_generation' }
  | { readonly kind: 'quiet_window'; readonly hold: QuiesceHoldKind }
  | { readonly kind: 'origin_subspan' }

/**
 * A proof round's isolation state on the host: `proving` until its settlement
 * ran; then a non-quiet-window round is `settled` and its `afterEach` cleanups ride per-hop leases.
 */
export type RoundIsolation =
  | { readonly phase: 'proving'; readonly claim: IsolationClaim }
  | { readonly phase: 'settled' }

const ORIGIN_BOUND: IsolationClaim = Object.freeze({ kind: 'origin_bound' })
/** A universal round may settle any window-reading candidate (tenancy), so it holds the strictest prove window. */
const UNIVERSAL_CLAIM: IsolationClaim = Object.freeze({
  kind: 'quiet_window',
  hold: 'exclusive_prove',
})

/**
 * C100 M3: what a round's DECLARED oracle (its claim) alone says about the origin isolation its verdict needs — the
 * route row's own `isolation` declaration ({@link IsolationClaim}), never a model choice; an unroutable oracle is
 * `origin_bound` (it holds the origin); the universal proof (no declared oracle) holds an exclusive quiet window.
 */
export function isolationClaimOf(oracle: string): IsolationClaim {
  if (isUniversalProveOracle(oracle)) return UNIVERSAL_CLAIM
  const route = resolveOracleRoute(oracle)
  return route === null ? ORIGIN_BOUND : route.spec.isolation
}

/**
 * C100 M3: the TOTAL host isolation function of one round hop: the round's {@link IsolationClaim} and the hop's host
 * plant provenance decide it (never the model). A twin-key plant is lock-free only for a `plant_scoped` claim, a fresh
 * jar generation sign-in for every claim but a quiet window (whose window must cover the round's setup traffic).
 */
export function hostIsolationOf(
  claim: IsolationClaim,
  plant: HopPlantProvenance,
): IsolationWitness {
  switch (claim.kind) {
    case 'quiet_window':
      return { kind: 'quiet_window', hold: claim.hold }
    case 'token_unique':
      return { kind: 'token_unique' }
    case 'plant_scoped':
    case 'origin_bound':
      switch (plant.kind) {
        case 'fresh_jar_generation':
          return { kind: 'fresh_jar_generation' }
        case 'planted_twin_key':
          return claim.kind === 'plant_scoped'
            ? { kind: 'twin_key_isolated' }
            : { kind: 'origin_subspan' }
        case 'unplanted':
          return { kind: 'origin_subspan' }
        default:
          return assertNever(plant, 'HopPlantProvenance')
      }
    default:
      return assertNever(claim, 'IsolationClaim')
  }
}

/** Whether a proof round of `oracle` settles on an origin quiet window ({@link quietWindowHoldOf}). */
export function oracleReadsQuiesceWindow(oracle: string): boolean {
  return quietWindowHoldOf(oracle) !== null
}

/** Host reject of a quiet-window round whose exclusive target-origin lease was refused (contested past the wait ceiling). */
export const QUIET_WINDOW_LEASE_CONTESTED = 'quiesce_lease_contested'

/** How a round attempt holds its origin: by its oracle's own claim, or (a replay of a disturbed round) under this hold. */
export type RoundHoldPlan = 'by_claim' | QuiesceHoldKind

/**
 * Whether an exchange the round never sent voided a burst window of its rejected settlement (the settlement that found it
 * names it on the round). A script that wrote its own request into the window would only do it again: never replayed.
 */
export const burstContaminatedBy = (
  state: Pick<RoundState, 'choreography' | 'exchanges'>,
  result: Pick<RoundExecutionResult, 'confirmed'>,
): boolean =>
  !result.confirmed &&
  state.choreography.burstIntruder !== null &&
  !state.exchanges.some(e => e.exchangeId === state.choreography.burstIntruder)

/**
 * Round open (C96 M3 SC-1): arm the round's exclusive target-origin quiet window WITHOUT touching the barrier. The
 * round's first target-origin hop acquires it (`roundHopQuiesceOf`) before that hop reaches the wire, so every
 * exchange of the round still lands inside its hold, while a script that fails before sending any traffic never queues
 * behind (or blocks) a sibling worker on `OriginQuiesceBarrier`.
 */
export function armQuietWindowAtRoundOpen(
  core: ProveHostCore,
  state: Pick<RoundState, 'explore' | 'session'>,
  oracle: string,
  hold: RoundHoldPlan = 'by_claim',
): void {
  if (state.explore) return
  const claim: IsolationClaim =
    hold === 'by_claim' ? isolationClaimOf(oracle) : { kind: 'quiet_window', hold }
  // C100 M3: every proof round's hops resolve their isolation witness from this claim (`roundHopQuiesceOf`).
  core.roundIsolation.set(state.session, { phase: 'proving', claim })
  if (core.originQuiesce.kind !== 'bound' || claim.kind !== 'quiet_window') return
  core.roundQuietWindows.set(state.session, { hold: claim.hold, outcome: { kind: 'pending' } })
}

/**
 * The round's failure when the barrier refused its armed quiet window (contested past the registered
 * `ORIGIN_QUIESCE_WAIT_MAX_MS`, or a disposed barrier): a {@link QUIET_WINDOW_LEASE_CONTESTED} transport failure the
 * script phase classifies, whatever the script did with its failed hop (nothing reached the target origin). A refusal
 * caused by the round's own abort (cancellation / timeout) is left to the script-phase classification
 * (`run_aborted` / `sandbox_timeout`); `null` when nothing was refused.
 */
export function quietWindowRefusalOf(
  core: ProveHostCore,
  session: string,
): ProveHttpTransportError | null {
  const outcome = core.roundQuietWindows.get(session)?.outcome
  if (outcome?.kind !== 'refused' || outcome.aborted) return null
  return new ProveHttpTransportError(
    `exclusive ${core.targetOrigin} quiesce lease refused on the round's first hop there (${outcome.why.code}); ` +
      `the round sent nothing to the origin: ${noTurnText(outcome.why)}`,
    QUIET_WINDOW_LEASE_CONTESTED,
  )
}

/**
 * Round end: drop the session's armed quiet window and isolation claim; `true` when the window was armed but never
 * requested (no target hop).
 */
export function releaseQuietWindow(core: ProveHostCore, session: string): boolean {
  const window = core.roundQuietWindows.get(session)
  core.roundQuietWindows.delete(session)
  core.roundIsolation.delete(session)
  return window?.outcome.kind === 'pending'
}

/**
 * The sign-ins a write proof on lab forks may credit to its round ({@link RoundSignInCredit} `before_baseline`), read off
 * the judged facts. The window must end on a read, and hold the same request of the same account, served, before every
 * write of another account. Both reads must have reached the same fork: two forks may differ for reasons no write in the
 * window explains. The two answers must differ: when they agree, whatever changed the app did so before the first one,
 * and that may have been the sign-in. Anything else credits none.
 */
function forkWriteSignInCreditOf(
  core: Pick<ProveHostCore, 'evidence' | 'roundLeases'>,
  session: string,
  judged: readonly RecordedProveExchange[],
): RoundSignInCredit {
  const factLog = evidenceFactLog(core.evidence)
  if (!factLog) return NO_SIGN_IN_CREDIT
  const facts = judged.flatMap(e => factLog.getExchange(e.exchangeId) ?? [])
  const dispatches = originDispatchLedgerOf(factLog)
  if (facts.length !== judged.length || !onForksOnly(dispatches.universesOf(facts)))
    return NO_SIGN_IN_CREDIT
  const bySeq = facts.toSorted((a, b) => a.seq - b.seq)
  const last = bySeq.at(-1)
  if (last === undefined || !isNonMutatingHop(last)) return NO_SIGN_IN_CREDIT
  const blamed = facts.filter(f => f.actor !== last.actor && !isNonMutatingHop(f))
  if (blamed.length === 0) return NO_SIGN_IN_CREDIT
  const lastReadFork = dispatches.universesOf([last])
  const first = bySeq.findLast(
    f =>
      f !== last &&
      dispatches.mayReach(f, lastReadFork) &&
      f.method === last.method &&
      f.origin === last.origin &&
      f.pathAndQuery === last.pathAndQuery &&
      f.rawRequestBody === last.rawRequestBody &&
      f.actor === last.actor &&
      blamed.every(w => dispatches.dispatchedAfterSeq(w) >= f.seq),
  )
  const status = first?.status ?? 0
  if (first === undefined || status < 200 || status >= 300) return NO_SIGN_IN_CREDIT
  if (status === last.status && first.rawResponseBody === last.rawResponseBody)
    return NO_SIGN_IN_CREDIT
  const held = [...(core.roundLeases.get(session)?.values() ?? [])]
  const forks = new Set(held.flatMap(h => (h.forkId !== null && isGranted(h) ? [h.forkId] : [])))
  return { kind: 'before_baseline', session, forks, reads: { first, last } }
}

/** Only a fork the round holds keeps others out, so a hold it waits for or was refused credits no sign-in there. */
function isGranted({ state }: RoundQuiesceHold): boolean {
  switch (state.kind) {
    case 'held':
      return true
    case 'asked':
    case 'refused':
      return false
    default:
      return assertNever(state, 'RoundHoldState')
  }
}

/**
 * C47 W1-S3b: the round's proof-window origin quiescence off the run fact log (`window` = the anchor .. readback
 * exchanges the kernel judges; absent slots skipped; of `verdictControls` only the last after the anchor extends the
 * end, see `ProveQuiesceSpan`) and its SE-08 telemetry: `kernel.<family>.quiesce_proof_verified`
 * when the minted proof holds, `coding_prove.quiesce.rejected.<code>` when it does not.
 *
 * EP-W0 M4a: a foreign fact the run dispatch ledger holds no send mark for under its observed `concurrent_live` mode
 * is `unstamped` and counts as sent before the readback (overlapping the window, never skipped as post-window); the
 * window mint reports the ledger's observed mode as `dispatch_ledger.mode.<mode>`, and a window wholly on lab forks (the
 * live target's and sibling forks' mutations are outside it) as `coding_prove.quiesce.fork_universe_isolated`.
 */
export function roundQuiesceWindowOf(
  core: ProveHostCore,
  state: Pick<RoundState, 'choreography' | 'exchanges' | 'notes' | 'session'>,
  window: readonly (RecordedProveExchange | undefined)[],
  mode: string,
  family: 'tenancy' | 'rbac',
  verdictControls: readonly RecordedProveExchange[],
): ProveQuiesceWindow {
  const judged = window.filter((e): e is RecordedProveExchange => e !== undefined)
  // A write proof concludes that nothing else wrote, and no record says what the round's own sign-in did to the app.
  const signInCredit: RoundSignInCredit =
    mode === 'read'
      ? { kind: 'own', session: state.session }
      : forkWriteSignInCreditOf(core, state.session, judged)
  const quiesce = proveOriginQuiesceWindow(
    core.evidence,
    state.exchanges,
    { judged, verdictControls },
    { ...roundQuiesceScopeOf(core, state.session, 'none'), signInCredit },
  )
  noteWindowRace(state, quiesce.writers)
  const reject = quiesceWindowReject(quiesce, mode)
  const factLog = evidenceFactLog(core.evidence)
  if (factLog) {
    const dispatches = originDispatchLedgerOf(factLog)
    core.onCounter?.(`dispatch_ledger.mode.${dispatches.mode}`)
    if (onForksOnly(dispatches.universesOf([...judged, ...verdictControls])))
      core.onCounter?.('coding_prove.quiesce.fork_universe_isolated')
    const anchorSeq = Math.min(...judged.map(e => factLog.getExchange(e.exchangeId)?.seq ?? 0))
    const isInWindow = (d: UnrecordedDispatch) => (d.settledAfterSeq ?? anchorSeq) >= anchorSeq
    if (
      signInCredit.kind === 'before_baseline' &&
      dispatches
        .unrecorded()
        .some(d => isInWindow(d) && isCreditedSignIn(d, signInCredit, dispatches))
    )
      core.onCounter?.('coding_prove.quiesce.fork_sign_in_before_baseline')
  }
  // EP-PROBE-ISO E9: the run-window quiescence proof (M5's stamped post-window cutoff reads the same run axis).
  if (quiesce.kind === 'run_window')
    core.onCounter?.('ep_probe_iso.quiesce_window.run_window_minted')
  core.onCounter?.(
    quiesce.kind === 'single_worker_transcript'
      ? 'coding_prove.quiesce.single_worker_transcript'
      : reject
        ? `coding_prove.quiesce.rejected.${reject}`
        : `kernel.${family}.quiesce_proof_verified`,
  )
  return quiesce
}
