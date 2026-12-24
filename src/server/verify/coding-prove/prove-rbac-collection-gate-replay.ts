/**
 * `collection_read_gate` owner replay (`layer: verify`; selection + one host-brokered read, the untouched kernel judges).
 *
 * The live dynamic premise's `collection_read_gate` scope needs a role-denial ledger PAIR on the probe's parent
 * collection: the probe persona refused (a wire `403` or typed authz denial, `readOutcomeOf`) and an outranking
 * same-tenant owner served on the EXACT same request. When the round (or the ledger's complete same-origin transcript:
 * an earlier round's exploration) already carries the probe persona's denial on a one-segment-up prefix collection
 * read (e.g. `GET /api/items?size=5 -> 403` beside a probe on `/api/items/7`) and no owner `200` pairs it (neither in
 * the ledger, the round nor the transcript), the host replays that exact recorded `pathAndQuery` at most ONCE per run
 * per peer (the shared owner-replay seam `replayReadAsOwner`, so a read the dominance pairing already replayed is
 * not sent again) under the ordered replay peers (`dominanceReplayPeersOf`: witnessed outranking, declared above,
 * flat-elevated / opaque, platform scope), stopping on the first served read. The ledger pairs the two (or not: a peer
 * refused too is no denial witness, so the kernel rejects). The resolver admits only witnesses sealed BEFORE a probe,
 * so the pair arms the NEXT round's premise (the re-prove), never this one. No path, key or value is guessed: the
 * request is the recorded one.
 *
 * An owner answer that is no listing (an entity read) pairs the denial as is. An owner listing pairs it only when it
 * CARRIES the probed item (the gate binds on that id). One sealed before the item was minted is stale: the host refreshes
 * it once per item and, once the fresh listing carries the item, re-reads the member's denial after it, because the
 * ledger appends a re-witness only when the EARLIER of its two reads is newer. A refreshed listing that still omits the
 * item arms nothing and is never re-sent for that item.
 */
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import {
  norm,
  type LiveDynamicDenialWitness,
} from '../inline/live-dynamic-role-premises-helpers.ts'
import type { RbacMemberAlivePort } from './prove-rbac-cutover-wiring.ts'
import { readOutcomeOf, type CalibrationRead } from './galois-rbac-calibration.ts'
import {
  isParentCollection,
  listedIdsOf,
  recordedReadsOf,
  replayPurposeOf,
  replayReadAsOwner,
  replayRequestOf,
  type RecordedRead,
  type ReplayableReadTarget,
} from './prove-rbac-dominance-pair.ts'
import { dominanceReplayPeersOf, type ReplayPeerPersona } from './prove-rbac-replay-peers.ts'
import { sendWithinBudget } from './prove-rbac-witness-plumbing.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** Outcome of the owner replay of an unpaired same-actor prefix-collection denial. */
export type CollectionGateOwnerReplay =
  | { readonly kind: 'sent'; readonly exchange: RecordedRequestExchange }
  | {
      readonly kind: 'skipped'
      readonly reason: 'no_unpaired_collection_denial' | 'no_outranking_owner' | 'already_replayed'
    }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

export const collectionGateReplayLabel = (r: CollectionGateOwnerReplay): string =>
  r.kind === 'skipped' ? r.reason : r.kind

/** What the replay reads of the probe. */
type GateProbe = Pick<RecordedProveExchange, 'exchangeId' | 'origin' | 'path' | 'actorPersona'>

/** One recorded same-origin `GET` the denial scan reads: a round exchange, or a hop of the ledger's same-origin transcript. */
interface CollectionRead extends CalibrationRead {
  readonly exchangeId: string
  readonly origin: string
  readonly framingHeaders: RecordedRead['framingHeaders']
  /** The primary ids the answer lists (`null`: it is no listing). */
  readonly listed: ReadonlySet<string> | null
}

/** An unpaired collection denial; `stale`: an owner was served the same request, on a listing without the probed item. */
interface UnpairedDenial {
  readonly origin: string
  readonly read: ReplayableReadTarget
  readonly stale: boolean
}

/**
 * The latest authz denial of the probe persona on a `GET` of the probe's parent collection (the round's hops outside
 * the ledger first, then the ledger's complete same-origin transcript) that no outranking persona was served on with a listing
 * carrying the probed item (ledger witness, round exchange or transcript hop), else `undefined`.
 */
function unpairedCollectionDenialOf(
  probe: GateProbe,
  reads: readonly CollectionRead[],
  witnesses: readonly LiveDynamicDenialWitness[],
  outranksProbe: (persona: string) => boolean,
): UnpairedDenial | undefined {
  const member = norm(probe.actorPersona)
  const ownerAnswers = (pathAndQuery: string): readonly (ReadonlySet<string> | null)[] => [
    ...witnesses
      .filter(w => norm(w.memberExchange.persona) === member && w.pathAndQuery === pathAndQuery)
      .map(w => listedIdsOf(w.ownerExchange)),
    ...reads
      .filter(
        e => e.pathAndQuery === pathAndQuery && e.outcome === 'served' && outranksProbe(e.persona),
      )
      .map(e => e.listed),
  ]
  const served = (pathAndQuery: string): boolean => {
    const purpose = replayPurposeOf(pathAndQuery, probe.path)
    const answers = ownerAnswers(pathAndQuery)
    const listings = answers.filter(ids => ids !== null)
    // Only a listing goes stale: an entity read never lists the item, so no refresh could ever bind it.
    if (purpose.kind === 'outcome' || listings.length === 0) return answers.length > 0
    return listings.some(ids => ids.has(purpose.itemId))
  }
  const read = reads.findLast(
    e =>
      e.exchangeId !== probe.exchangeId &&
      norm(e.persona) === member &&
      e.outcome === 'refused' &&
      e.framingHeaders !== null &&
      isParentCollection(e.pathAndQuery, probe.path) &&
      !served(e.pathAndQuery),
  )
  if (read === undefined || read.framingHeaders === null) return undefined
  const { origin, pathAndQuery, framingHeaders } = read
  return {
    origin,
    read: { pathAndQuery, framingHeaders },
    stale: ownerAnswers(pathAndQuery).length > 0,
  }
}

/**
 * Replay the unpaired prefix-collection denial's exact request as each nominated same-tenant replay peer
 * (`dominanceReplayPeersOf`) in order, until one is served (each exact request at most once per run and probed item).
 */
export async function replayCollectionGateOwner(input: {
  /** The run-scoped object shared with every other owner replay (the once-per-run key of {@link replayReadAsOwner}). */
  readonly runScope: object
  readonly port: Extract<RbacMemberAlivePort, { readonly kind: 'bound' }>
  readonly probe: GateProbe
  /** The probe principal's tenant (the settlement's resolved tenant: replay peers are same-tenant). */
  readonly tenant: string
  readonly exchanges: readonly RecordedProveExchange[]
  /** The ledger's complete same-origin transcript of the probe origin (`[]`: truncated or none). */
  readonly transcript: readonly RecordedRequestExchange[]
  readonly witnesses: readonly LiveDynamicDenialWitness[]
  readonly personas: readonly ReplayPeerPersona[]
  /** The probe persona's configured facts (its declared rank orders the nomination). */
  readonly actor: ReplayPeerPersona
  readonly outranksProbe: (persona: string) => boolean
}): Promise<CollectionGateOwnerReplay> {
  const { port, probe } = input
  const reads: CollectionRead[] = recordedReadsOf(input.transcript, input.exchanges)
    .filter(e => norm(e.origin) === norm(probe.origin) && e.method.toUpperCase() === 'GET')
    .map(e => ({ ...e, outcome: readOutcomeOf(e), listed: listedIdsOf(e) }))
  const denial = unpairedCollectionDenialOf(probe, reads, input.witnesses, input.outranksProbe)
  if (denial === undefined) return { kind: 'skipped', reason: 'no_unpaired_collection_denial' }
  const peers = dominanceReplayPeersOf({
    personas: input.personas,
    actor: input.actor,
    tenant: input.tenant,
    outranksProbe: input.outranksProbe,
  })
  if (peers.length === 0) return { kind: 'skipped', reason: 'no_outranking_owner' }
  const { origin, read } = denial
  const purpose = replayPurposeOf(read.pathAndQuery, probe.path)
  let last: CollectionGateOwnerReplay = { kind: 'skipped', reason: 'already_replayed' }
  for (const peer of peers) {
    const out = await replayReadAsOwner({
      runScope: input.runScope,
      port,
      origin,
      owner: peer.id,
      read,
      purpose,
    })
    if (out.kind === 'already_replayed') continue
    if (out.kind === 'budget_exhausted') return out
    last = out
    if (readOutcomeOf(out.exchange) !== 'served') continue
    const carries =
      purpose.kind === 'lists_item' && listedIdsOf(out.exchange)?.has(purpose.itemId) === true
    if (!denial.stale || !carries) return out
    const reDenial = await sendWithinBudget(
      port.send,
      replayRequestOf(port, origin, probe.actorPersona, read),
    )
    return reDenial.kind === 'budget_exhausted' ? reDenial : out
  }
  return last
}
