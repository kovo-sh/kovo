/**
 * The ONE origin quiesce admission of every broker entry a coding prove round makes: `kovo.http` hops, `kovo.ws`
 * conversations and `kovo.browser` page subrequests alike resolve it here, so no round transport can enter the broker
 * on a foreign per-hop lease and park behind the round's own exclusive hold (`roundQuiesceHoldOf`).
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
import {
  type NoOriginTurn,
  OriginQuiesceError,
} from '../../boundary/transport/origin-quiesce-barrier.ts'
import { isErr, mapResult, ok, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import type { ProveHostCore, RoundQuiesceHold, RoundQuietWindow } from './prove-host-core.ts'
import {
  awaitRoundFsSentinelHold,
  refusalAmong,
  roundHoldOn,
  roundQuiesceHoldOf,
  settleRoundLease,
} from './prove-round-origin-lease.ts'
import type { HopDial } from './prove-fork-round-ledger.ts'
import type { QuiesceLeaseEnd } from './prove-host-port-seams.ts'
import type { HopCustody, RuntimeHopRound } from '../../core/ports/kovo-scan-runtime-http.ts'
import { hopCustodyOf, pageHopDialOf } from './prove-fork-universe.ts'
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

/** {@link admitRoundHop} for a page subrequest, whose caller takes no refusal as a value yet: it is thrown. */
export async function roundHopQuiesceOf(
  ...args: Parameters<typeof admitRoundHop>
): Promise<ProveHopQuiesce> {
  return unwrapOrThrow(await admitRoundHop(...args), why => new OriginQuiesceError(why))
}

/**
 * The admission of one broker entry the round makes on `origin` over the hop's own `dial`, with the hop's host `plant`
 * provenance (see {@link ProveHopQuiesce}): an origin the round already holds is re-entered whatever the witness (a round
 * never mixes leases on one origin); otherwise the hop's {@link IsolationWitness} decides. After a refusal the hop must
 * not be sent.
 */
export async function admitRoundHop(
  core: ProveHostCore,
  state: RoundView,
  origin: string,
  signal: AbortSignal,
  plant: HopPlantProvenance,
  dial: HopDial,
): Promise<Result<ProveHopQuiesce, NoOriginTurn>> {
  if (!core.allowedOrigins.has(origin)) return ok(HOP_LEASE)
  // A held origin first: an explore session holds one only across the host's refused-then-done replay window.
  if (roundHoldOn(core, state.session, origin, dial))
    return mapResult(await heldPlaneLeaseOf(core, state, origin, dial), heldAdmission)
  if (state.explore) return ok(HOP_LEASE)
  const isolation = core.roundIsolation.get(state.session)
  if (isolation?.phase === 'settled') {
    // Settled round (verdict fixed): its `afterEach` cleanups never re-take an exclusive origin hold.
    core.onCounter?.('coding_prove.quiesce.cleanup_hop_unleased')
    return ok(await lockFreeAdmission(core, state, signal))
  }
  const witness =
    isolation === undefined ? UNARMED_WITNESS : hostIsolationOf(isolation.claim, plant)
  switch (witness.kind) {
    case 'token_unique':
    case 'twin_key_isolated':
    case 'fresh_jar_generation':
      core.onCounter?.('coding_prove.quiesce.lock_free_admitted')
      core.onCounter?.(`coding_prove.quiesce.lock_free_admitted.${witness.kind}`)
      return ok(await lockFreeAdmission(core, state, signal))
    case 'quiet_window':
      return mapResult(
        await quietWindowLeaseOf(core, state, origin, signal, witness.hold, dial),
        heldAdmission,
      )
    case 'origin_subspan':
      core.onCounter?.('coding_prove.quiesce.origin_subspan_requested')
      return mapResult(
        await roundQuiesceHoldOf(core, state, origin, signal, 'exclusive_prove', dial),
        heldAdmission,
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
): Promise<Result<string, NoOriginTurn>> {
  const leases = core.roundLeases.get(state.session)
  const { lane, domain } = roundPlaneLanesOf(core, origin, dial)
  const refused = await refusalAmong(domain.flatMap(o => leases?.get(o) ?? []))
  return refused ?? leases!.get(lane)!.pending
}

/** The admission of a hop on a granted hold (`null`: the quiesce port is unbound). */
export const heldAdmission = (leaseToken: string | null): ProveHopQuiesce =>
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
): Promise<Result<string | null, NoOriginTurn>> {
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
 * (the prove host rejects the round `quiesce_lease_contested`) and handed on: the hop fails closed, and every later hop
 * there re-enters the same refused hold, so nothing of the round reaches the origin unleased.
 */
async function acquireLazyQuietWindow(
  core: ProveHostCore,
  state: Pick<RoundState, 'session' | 'clock' | 'caller'>,
  origin: string,
  window: RoundQuietWindow,
  signal: AbortSignal,
  dial: HopDial,
): Promise<Result<string | null, NoOriginTurn>> {
  window.outcome = { kind: 'requested' }
  core.onCounter?.('coding_prove.quiesce.lease_at_round_open')
  const answer = await roundQuiesceHoldOf(core, state, origin, signal, window.hold, dial)
  if (isErr(answer)) {
    const why = answer.error
    core.onCounter?.(`coding_prove.quiesce.lease_at_round_open_refused.${why.code}`)
    window.outcome = { kind: 'refused', why, aborted: signal.aborted }
  }
  return answer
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
  const held = origins?.get(lane)?.state
  // Only the hold this hop was admitted on: a sibling hop of the round that already yielded it re-acquired a new one.
  if (origins === undefined || held?.kind !== 'held' || held.leaseToken !== leaseToken) return false
  // W0-M2b: the lease key is the plane domain: every granted hold of the domain yields together (never a partial one).
  giveBackGranted(core, origins, domain, 'throttle_yield')
  core.onCounter?.('coding_prove.quiesce.lease_yielded.throttle')
  return true
}

/** {@link yieldRoundSubspanHold} of whatever hold the round has on `origin`: a hop waits before it was admitted on one. */
export function yieldRoundHoldOn(
  core: ProveHostCore,
  session: string,
  origin: string,
  dial: HopDial,
): void {
  const state = roundHoldOn(core, session, origin, dial)?.state
  if (state === undefined) return
  switch (state.kind) {
    case 'held':
      yieldRoundSubspanHold(core, session, origin, state.leaseToken, dial)
      return
    case 'asked':
    case 'refused':
      // The wait keeps nobody out: there is no hold to give back.
      return
    default:
      assertNever(state, 'RoundHoldState')
  }
}

/** Give back the granted holds on `lanes`; returns how many. */
function giveBackGranted(
  core: ProveHostCore,
  holds: Map<string, RoundQuiesceHold>,
  lanes: readonly string[],
  end: QuiesceLeaseEnd,
): number {
  let given = 0
  for (const lane of lanes) {
    const state = holds.get(lane)?.state
    if (state === undefined) continue
    switch (state.kind) {
      case 'held':
        holds.delete(lane)
        settleRoundLease(core, state.leaseToken, end)
        given += 1
        continue
      case 'asked':
      case 'refused':
        // Nothing to give back. The record stays: round end takes a late grant, a later hop meets the same refusal.
        continue
      default:
        return assertNever(state, 'RoundHoldState')
    }
  }
  return given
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
  if (origins === undefined) return
  const given = giveBackGranted(core, origins, [...origins.keys()], 'round_end')
  if (given > 0) core.onCounter?.('coding_prove.quiesce.lease_yielded.cleanup', given)
}

/** Per-subrequest admission of a page living on `page`: {@link roundHopQuiesceOf} under the round's effective signal. */
export function roundBrowserQuiesceOf(
  core: ProveHostCore,
  state: RoundState,
  page: HopDial,
): ProveRoundQuiesceOf {
  return async origin => {
    // The hop's one dial decides its lane and its custody (an explore round's live page is a `shared_explore` hop).
    const dial = await pageHopDialOf(core, state, page, origin)
    const signal = effectiveRoundSignal(state.signal)
    const quiesce = await roundHopQuiesceOf(core, state, origin, signal, UNPLANTED_HOP, dial)
    return {
      ...quiesce,
      hopCustody: hopCustodyOf(core, state.explore, dial),
      round: { kind: 'round', session: state.session },
    }
  }
}
