/**
 * The ONE origin quiesce admission of every broker entry a coding prove round makes: `kovo.http` hops, `kovo.ws`
 * conversations and `kovo.browser` page subrequests alike resolve it here, so no round transport can enter the broker
 * on a foreign per-hop lease and park behind the round's own exclusive hold (`roundQuiesceLeaseOf`).
 *
 * C100 M3: admission follows the hop's host-computed {@link IsolationWitness} (`hostIsolationOf` over the round's
 * armed claim and the hop's host plant provenance). The lock-free witnesses (`token_unique`, `twin_key_isolated`,
 * `fresh_jar_generation`) ride the broker's per-hop lease and never take an exclusive origin hold; a `quiet_window`
 * round holds its armed window for the whole round; an `origin_subspan` hop opens a standard `exclusive_prove` hold
 * the round yields across throttle sleeps ({@link yieldRoundSubspanHold}) and `afterEach` cleanups
 * ({@link settleRoundIsolation}).
 *
 * Every hold sits on the lane of the hop's dial (`roundPlaneLanesOf`): a hop into a lab fork holds that fork's own lane,
 * so rounds on separate forks (and the live target) prove concurrently, each still exclusive on its own state.
 */
import { assertNever } from '../../run-status.ts'
import type { ProveHostCore, RoundQuietWindow } from './prove-host-core.ts'
import {
  awaitRoundFsSentinelHold,
  roundHoldOn,
  roundQuiesceHoldOf,
  settleRoundLease,
} from './prove-round-origin-lease.ts'
import { CANONICAL_DIAL, type HopDial } from './prove-fork-round-ledger.ts'
import type { HopCustody, RuntimeHopRound } from '../../core/ports/kovo-scan-runtime-http.ts'
import { assertCanonicalUniverse, hopCustodyOf } from './prove-fork-universe.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'
import {
  hostIsolationOf,
  UNPLANTED_HOP,
  type HopPlantProvenance,
  type IsolationWitness,
} from './prove-quiet-window.ts'
import { roundPlaneLanesOf } from './prove-state-plane-domain.ts'

/**
 * Origin quiesce admission of one round broker entry: a held hop rides its round's exclusive lease (`round_lease`,
 * re-entered on the broker, so the round never waits on itself); an explore hop, a lock-free witnessed proof hop, an
 * origin outside the round's approved scope (a page's passive asset host), or a proof round whose quiesce port is
 * unbound (counted by the prove host) enters on the broker's own per-hop lease.
 */
export type ProveHopQuiesce =
  | { readonly kind: 'hop_lease' }
  | { readonly kind: 'round_lease'; readonly leaseToken: string }

/**
 * A round's admission resolver for the origin a broker entry targets (`kovo.browser` subrequests), with what the host
 * stamps on every page hop: the round's {@link HopCustody} (the broker's local-lab recon guard) and the round itself.
 */
export type ProveRoundQuiesceOf = (
  origin: string,
) => Promise<ProveHopQuiesce & { readonly hopCustody: HopCustody; readonly round: RuntimeHopRound }>

const HOP_LEASE: ProveHopQuiesce = Object.freeze({ kind: 'hop_lease' })
/** An unarmed proof round (no claim at round open) holds the origin exactly as before C100: never lock-free. */
const UNARMED_WITNESS: IsolationWitness = Object.freeze({ kind: 'origin_subspan' })

type RoundView = Pick<RoundState, 'explore' | 'session' | 'clock' | 'caller'>

/**
 * The admission of one broker entry the round makes on `origin` over the hop's own `dial`, with the hop's host `plant` provenance (see
 * {@link ProveHopQuiesce}): an origin the round already holds is re-entered whatever the witness (a round never
 * mixes leases on one origin); otherwise the hop's {@link IsolationWitness} decides.
 */
export async function roundHopQuiesceOf(
  core: ProveHostCore,
  state: RoundView,
  origin: string,
  signal: AbortSignal,
  plant: HopPlantProvenance,
  dial: HopDial,
): Promise<ProveHopQuiesce> {
  if (!core.allowedOrigins.has(origin)) return HOP_LEASE
  // A held origin first: an explore session holds one only across the host's refused-then-done replay window.
  if (roundHoldOn(core, state.session, origin, dial))
    return { kind: 'round_lease', leaseToken: await heldPlaneLeaseOf(core, state, origin, dial) }
  if (state.explore) return HOP_LEASE
  const isolation = core.roundIsolation.get(state.session)
  if (isolation?.phase === 'settled') {
    // Settled round (verdict fixed): its `afterEach` cleanups never re-take an exclusive origin hold.
    core.onCounter?.('coding_prove.quiesce.cleanup_hop_unleased')
    return lockFreeAdmission(core, state, signal)
  }
  const witness =
    isolation === undefined ? UNARMED_WITNESS : hostIsolationOf(isolation.claim, plant)
  switch (witness.kind) {
    case 'token_unique':
    case 'twin_key_isolated':
    case 'fresh_jar_generation':
      core.onCounter?.('coding_prove.quiesce.lock_free_admitted')
      core.onCounter?.(`coding_prove.quiesce.lock_free_admitted.${witness.kind}`)
      return lockFreeAdmission(core, state, signal)
    case 'quiet_window':
      return heldAdmission(
        await quietWindowLeaseOf(core, state, origin, signal, witness.hold, dial),
      )
    case 'origin_subspan':
      core.onCounter?.('coding_prove.quiesce.origin_subspan_requested')
      return heldAdmission(
        await roundQuiesceHoldOf(core, state, origin, signal, 'exclusive_prove', dial),
      )
    default:
      return assertNever(witness, 'IsolationWitness')
  }
}

/** A lock-free hop still waits for its round's file-sentinel lock grant: no sentinel hop reaches the wire unlocked. */
async function lockFreeAdmission(
  core: ProveHostCore,
  state: RoundView,
  signal: AbortSignal,
): Promise<ProveHopQuiesce> {
  await awaitRoundFsSentinelHold(core, state.session, signal)
  return HOP_LEASE
}

/** A held origin's lease, once every origin of its plane domain the session holds is granted (W0-M2b). */
async function heldPlaneLeaseOf(
  core: ProveHostCore,
  state: RoundView,
  origin: string,
  dial: HopDial,
): Promise<string> {
  const leases = core.roundLeases.get(state.session)
  const { lane, domain } = roundPlaneLanesOf(core, origin, dial)
  await Promise.all(domain.map(o => leases?.get(o)?.pending))
  return leases!.get(lane)!.pending
}

const heldAdmission = (leaseToken: string | null): ProveHopQuiesce =>
  leaseToken === null ? HOP_LEASE : { kind: 'round_lease', leaseToken }

/**
 * A quiet-window round's hold on `origin`: on the target origin's plane domain (W0-M2b: every in-scope origin of the
 * unattested shared plane, or the dialed fork's one lane) the round's armed window opens THAT window's hold
 * (`exclusive_burst` for a burst window,
 * `exclusive_prove` for a mutation-epoch window) over the whole domain on its first hop there, before the hop reaches
 * the wire: no exchange of the round precedes its hold, yet a script that fails before any traffic never queues on the
 * barrier (C96 M3 SC-1). Any other approved origin opens a standard `exclusive_prove` hold.
 */
function quietWindowLeaseOf(
  core: ProveHostCore,
  state: RoundView,
  origin: string,
  signal: AbortSignal,
  hold: RoundQuietWindow['hold'],
  dial: HopDial,
): Promise<string | null> {
  const { lane } = roundPlaneLanesOf(core, origin, dial)
  const targetPlane = roundPlaneLanesOf(core, core.targetOrigin, dial).domain.includes(lane)
  const window = targetPlane ? core.roundQuietWindows.get(state.session) : undefined
  if (window?.outcome.kind === 'pending')
    return acquireLazyQuietWindow(core, state, origin, window, signal, dial)
  const held = targetPlane ? hold : 'exclusive_prove'
  return roundQuiesceHoldOf(core, state, origin, signal, held, dial)
}

/**
 * The armed quiet window's acquisition on the round's first target-origin hop. A refusal is recorded on the window
 * (the prove host rejects the round `quiesce_lease_contested`) and rethrown: the hop fails closed, and every later hop
 * there re-enters the same refused hold, so nothing of the round reaches the origin unleased.
 */
async function acquireLazyQuietWindow(
  core: ProveHostCore,
  state: Pick<RoundState, 'session' | 'clock' | 'caller'>,
  origin: string,
  window: RoundQuietWindow,
  signal: AbortSignal,
  dial: HopDial,
): Promise<string | null> {
  window.outcome = { kind: 'requested' }
  core.onCounter?.('coding_prove.quiesce.lease_at_round_open')
  try {
    return await roundQuiesceHoldOf(core, state, origin, signal, window.hold, dial)
  } catch (err) {
    const raw = (err as { code?: unknown } | null)?.code
    const code = typeof raw === 'string' ? raw : 'error'
    core.onCounter?.(`coding_prove.quiesce.lease_at_round_open_refused.${code}`)
    const message = err instanceof Error ? err.message : String(err)
    window.outcome = { kind: 'refused', code, message, aborted: signal.aborted }
    throw err
  }
}

/** Whether the round may yield its granted holds: an armed, non-quiet-window round still proving. */
function yieldsHolds(core: ProveHostCore, session: string): boolean {
  const isolation = core.roundIsolation.get(session)
  return isolation?.phase === 'proving' && isolation.claim.kind !== 'quiet_window'
}

/**
 * A non-burst wait (a broker throttle sleep) of one hop: an `origin_subspan` round releases its GRANTED hold on
 * `origin` before the wait, so no exclusive lock is held across it; the hop re-resolves its admission after the wait
 * (the next hop re-acquires lazily). A quiet-window round keeps its hold (its window spans the whole round, exactly as
 * `kovo.settle` keeps it), and an unarmed round holds as before. The yield retires nothing (`throttle_yield`): a sibling
 * hop of the live round still on the wire keeps blocking foreign drains, and never taints an overlapping window
 * `uncertainEpoch`. Returns whether a hold was released.
 */
export function yieldRoundSubspanHold(
  core: ProveHostCore,
  session: string,
  origin: string,
  leaseToken: string,
  dial: HopDial,
): boolean {
  if (!yieldsHolds(core, session)) return false
  const origins = core.roundLeases.get(session)
  const { lane, domain } = roundPlaneLanesOf(core, origin, dial)
  const held = origins?.get(lane)
  // Only the hold this hop was admitted on: a sibling hop of the round that already yielded it re-acquired a new one.
  if (origins === undefined || held === undefined || held.settled !== leaseToken) return false
  // W0-M2b: the lease key is the plane domain: every granted hold of the domain yields together (never a partial one).
  for (const o of domain) {
    const sibling = origins.get(o)
    if (sibling?.settled === null || sibling === undefined) continue
    origins.delete(o)
    settleRoundLease(core, sibling.settled, 'throttle_yield')
  }
  core.onCounter?.('coding_prove.quiesce.lease_yielded.throttle')
  return true
}

/**
 * After settlement, BEFORE `afterEach` cleanups: a non-quiet-window
 * round's verdict is fixed, so it releases every granted origin hold and its cleanup hops ride per-hop leases. A
 * quiet-window round keeps its hold through cleanups (C59 restore custody re-probes under it); a still-pending
 * acquisition is released by round end (`releaseRoundQuiesce`).
 */
export function settleRoundIsolation(core: ProveHostCore, session: string): void {
  if (!yieldsHolds(core, session)) return
  core.roundIsolation.set(session, { phase: 'settled' })
  const origins = core.roundLeases.get(session)
  for (const [origin, held] of origins ?? []) {
    if (held.settled === null) continue
    origins?.delete(origin)
    settleRoundLease(core, held.settled, 'round_end')
    core.onCounter?.('coding_prove.quiesce.lease_yielded.cleanup')
  }
}

/** `kovo.browser`'s per-subrequest admission: {@link roundHopQuiesceOf} under the round's effective signal. */
export function roundBrowserQuiesceOf(core: ProveHostCore, state: RoundState): ProveRoundQuiesceOf {
  // Page hops dial the canonical universe: an explore round's page is a `shared_explore` hop, a proof round's isolated.
  return async origin => {
    // A page opened before the round's fork must not keep reading the live target beside forked `kovo.http` hops.
    assertCanonicalUniverse(state, 'kovo.browser')
    const signal = effectiveRoundSignal(state.signal)
    const quiesce = await roundHopQuiesceOf(
      core,
      state,
      origin,
      signal,
      UNPLANTED_HOP,
      CANONICAL_DIAL,
    )
    return {
      ...quiesce,
      hopCustody: hopCustodyOf(core, state.explore, { kind: 'canonical' }),
      round: { kind: 'round', session: state.session },
    }
  }
}
