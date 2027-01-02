/**
 * The universe of a proof round that ran on the live target (`layer: verify`, sync, zero sends): `canonical_live`, or
 * `null` whenever one witness is missing. Only a target attested as never forkable has one, and only while the round had
 * it for itself: the broker counted every mutation from the round's first hop to its last, and no other worker's dispatch
 * of any method (a `GET` may redeem an invite) reached the target meanwhile. The sibling control is the round's own: the
 * prober was refused an object `O_0` before the owner's plant, and the owner is served that `O_0` between plant and probe.
 */
import type { StateUniverse } from '../../../kernel/authz/types.ts'
import type { SealedSighting } from '../prove-auto-infer.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { evidenceFactLog } from '../prove-host-ports.ts'
import { originDispatchLedgerOf } from '../prove-origin-dispatch-ledger.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  roundQuiesceScopeOf,
} from '../prove-prior-run-grants.ts'
import type { RoundState } from '../prove-round-state.ts'
import { around, sameActor, sameAddress, senderOf, served, sharedSpelling } from './round-hops.ts'

type LiveUniverse = Extract<StateUniverse, { readonly kind: 'canonical_live' }>

/** What the seal reads of the host: the run's fact log and the round's leases on the target. */
export type LiveWindowCore = Pick<
  ProveHostCore,
  'evidence' | 'originQuiesce' | 'roundLeases' | 'onCounter' | 'allowedOrigins'
>
type LiveRound = Pick<RoundState, 'exchanges' | 'session' | 'fork'>

/** The attestation a live round of a target that can never fork carries (`null`: any other round). */
export function liveWitnessOf({
  fork: { universe, scopes },
}: Pick<RoundState, 'fork'>): LiveUniverse['unforkable'] | null {
  const { plan } = universe
  if (universe.kind !== 'live' || plan.kind !== 'shared_recon_readonly') return null
  return scopes.length === 0 ? plan.unforkable : null
}

/** The broker's mutation epochs over the whole round, unless a dispatch the round never made overlaps it. */
function exclusiveWindowOf(
  core: LiveWindowCore,
  state: LiveRound,
): LiveUniverse['exclusiveWindowQuiesce']['mutations'] | null {
  const log = evidenceFactLog(core.evidence)
  const own = new Set(state.exchanges.map(e => e.exchangeId))
  const seqs = [...own].map(id => log?.getExchange(id)?.seq)
  const known = seqs.filter(seq => seq !== undefined)
  if (log === undefined || known.length === 0 || known.length !== seqs.length) return null
  const window = { anchorSeq: Math.min(...known), endSeq: Math.max(...known) }
  const dispatches = originDispatchLedgerOf(log)
  const universes = dispatches.universesOf(state.exchanges)
  const unrecorded = dispatches.unrecordedInWindow(window, universes)
  const foreign = log
    .orderedExchanges()
    .some(
      f =>
        !own.has(f.exchangeId) &&
        f.seq >= window.anchorSeq &&
        dispatches.dispatchedAfterSeq(f) < window.endSeq &&
        dispatches.mayReach(f, universes),
    )
  if (foreign || unrecorded.spans.length > 0 || unrecorded.abandonedOverflowed) return null
  const quiesce = proveOriginQuiesceWindow(
    core.evidence,
    state.exchanges,
    judgedQuiesceSpan(state.exchanges),
    roundQuiesceScopeOf(core, state.session, 'none'),
  )
  const isQuiet = quiesce.kind === 'run_window' && quiesce.proof.kind === 'broker_origin_quiesced'
  return isQuiet && !quiesce.proof.uncertainEpoch && quiesce.proof.foreignMutationsInWindow === 0
    ? quiesce.proof
    : null
}

/**
 * `O_0`: refused to the prober before the owner's plant, in the probe's own method (a refused `GET` says nothing about a
 * write), and served to the owner between that plant and the probe.
 */
function siblingControlOf(
  hops: readonly SealedSighting[],
  probe: SealedSighting,
  isRead: (hop: SealedSighting) => boolean,
) {
  const at = hops.indexOf(probe)
  const pairs = hops.slice(0, at).flatMap((reads, i) => {
    if (senderOf(reads) !== 'named' || sameActor(reads, probe)) return []
    if (!isRead(reads) || !served(reads)) return []
    const plant = around(hops, reads, h => sameActor(h, reads) && !isRead(h)).before
    if (plant === undefined) return []
    const denied = hops
      .slice(0, Math.min(i, hops.indexOf(plant)))
      .filter(
        h =>
          sameActor(h, probe) &&
          h.ex.method === probe.ex.method &&
          !served(h) &&
          sameAddress({ ...h.ex, method: reads.ex.method }, reads.ex),
      )
    return denied.map(h => ({ reads, denied: h }))
  })
  // A refusal in the probe's own spelling speaks for the probe's operation.
  const spelled = (p: (typeof pairs)[number]): number => sharedSpelling(p.denied, probe)
  return pairs.sort((a, b) => spelled(b) - spelled(a))[0]
}

export function canonicalLiveUniverseOf(
  core: LiveWindowCore,
  state: LiveRound,
  hops: readonly SealedSighting[],
  probe: SealedSighting,
  isRead: (hop: SealedSighting) => boolean,
): LiveUniverse | null {
  const unforkable = liveWitnessOf(state)
  const sibling = siblingControlOf(hops, probe, isRead)
  if (unforkable === null || sibling === undefined) return null
  const mutations = exclusiveWindowOf(core, state)
  if (mutations === null) return null
  return {
    kind: 'canonical_live',
    unforkable,
    ownerReadsSiblingO0Ref: sibling.reads.at.ref,
    preBirthSiblingDeniedRef: sibling.denied.at.ref,
    exclusiveWindowQuiesce: { mutations, dispatches: hops.map(h => h.at.ref) },
  }
}
