/**
 * Run-level wire dominance: a capsule records one round, so the exchanges that rank its principals (`dominatesOnWire`)
 * usually sit elsewhere in the run. This attaches the one pair of recorded reads that ranks each same-operation principal
 * above the probe actor; beside a read probe, for a configured equal that no pair ranks, the actor's own refusal
 * (`isRestrictedOnWire`) and whatever withholds that peer (a shared-out route, a wire rank of the actor above it). All of
 * it rides as uncited run-wide exchanges (`claims.priorRunGrants`): it is no control of the round, and a reviewer's case file never lists it.
 * Every lab fork copies one start state, so a rank read on another fork than the probe's holds for the probe too, unless an
 * earlier write of that fork may have changed it (`RunWireView.readAlone`).
 * Pure over the decoded run rows; the caller reads whole exchanges.
 */
import { leadOperationKeyCovers } from '../../core/url/lead-operation-key.ts'
import { foldStatus } from '../../protocol/wire-outcome.ts'
import { ranOnForeignFork } from '../policy-corroboration/fork-universe-scope.ts'
import {
  NO_RUN_AUTHORITY,
  statePollutionOf,
  type SuspectedGrantFact,
} from '../policy-corroboration/state-pollution.ts'
import {
  decodedRequestOf,
  dominatesOnWire,
  isConfiguredEqual,
  isAnonymousKisFact,
  isRestrictedOnWire,
  operationKeyOf,
  sameOperationFactsOf,
} from '../policy-corroboration/wire-facts.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import type { RunWireSummary } from './run-wire-rows.ts'

/** What the attachment reads of the run. */
export interface RunWireView {
  readonly rows: readonly RunWireSummary[]
  readonly readExchange: (id: string) => KisFact | null
  /** A served write of the run changed what one of these principals may read there: the pair ranks nobody. */
  readonly isFlipped: (facts: readonly KisFact[]) => boolean
  /** One recorded read as a capsule of its own, beside the earlier writes that may have changed it; `null`: unreadable. */
  readonly readAlone: (read: KisFact) => KernelInputSnapshotV1 | null
}

const isPolicyRefusal = (r: RunWireSummary): boolean =>
  r.reading === 'refused_document' ||
  (r.reading === 'refused' && foldStatus(r.status).kind === 'forbidden')

/** A cut answer counts: the status served it, and what it holds is asked of the whole exchange (`dominatesOnWire`). */
const isServed = (r: RunWireSummary): boolean =>
  r.reading === 'served' || r.reading === 'served_unread'

/** The run's object-free reads that served `peer` and refused `actor`, never the reverse: per operation, the first pair of each two universes. */
function rankingPairsOf(
  rows: readonly RunWireSummary[],
  origin: string,
  peer: string,
  actor: string,
): readonly (readonly [served: string, refused: string])[] {
  const reads = rows.filter(r => r.origin === origin && r.isReadOperation && r.namesNoObject)
  const by = (who: string, holds: (r: RunWireSummary) => boolean): readonly RunWireSummary[] =>
    reads.filter(r => r.personaHandle === who && holds(r))
  const [peerServed, peerRefused] = [by(peer, isServed), by(peer, isPolicyRefusal)]
  const [actorServed, actorRefused] = [by(actor, isServed), by(actor, isPolicyRefusal)]
  const pairs = new Map<string, readonly [string, string]>()
  for (const refused of actorRefused) {
    const { operationKey, target } = refused
    const onOperation = (r: RunWireSummary): boolean => r.operationKey === operationKey
    if (actorServed.some(onOperation) && peerRefused.some(onOperation)) continue
    for (const win of peerServed) {
      if (!onOperation(win) || win.target.document !== target.document) continue
      const key = JSON.stringify([operationKey, win.forkId, refused.forkId])
      if (!pairs.has(key)) pairs.set(key, [win.id, refused.id])
    }
  }
  return [...pairs.values()]
}

/** The actor's refusals on object-free reads the run never served it: the first of each operation and universe. */
function ownRefusalsOf(
  rows: readonly RunWireSummary[],
  origin: string,
  actor: string,
): readonly string[] {
  const own = rows.filter(
    r => r.origin === origin && r.personaHandle === actor && r.isReadOperation && r.namesNoObject,
  )
  const served = new Set(own.flatMap(r => (isServed(r) ? [r.operationKey] : [])))
  const refused = new Map<string, string>()
  for (const r of own) {
    const key = JSON.stringify([r.operationKey, r.forkId])
    if (isPolicyRefusal(r) && !served.has(r.operationKey) && !refused.has(key))
      refused.set(key, r.id)
  }
  return [...refused.values()]
}

/** One object of the probe's operation that served `peer` and refused the actor: the two share the route out. */
function partitionPairOf(
  rows: readonly RunWireSummary[],
  probe: KisFact,
  peer: string,
): readonly string[] {
  const probeKey = operationKeyOf(probe, null)
  const onRoute = rows.filter(
    r =>
      r.origin === probe.origin &&
      (leadOperationKeyCovers(r.operationKey, probeKey) ||
        leadOperationKeyCovers(probeKey, r.operationKey)),
  )
  const refusals = onRoute.filter(r => r.personaHandle === probe.actorPersona && isPolicyRefusal(r))
  for (const w of onRoute) {
    if (w.personaHandle !== peer || !isServed(w)) continue
    const refused = refusals.find(
      r => r.target.document === w.target.document && r.target.objectKey === w.target.objectKey,
    )
    if (refused !== undefined) return [w.id, refused.id]
  }
  return []
}

/** The capsule with the exchanges attached. */
function withRunWideFacts(
  snapshot: KernelInputSnapshotV1,
  added: readonly KisFact[],
): KernelInputSnapshotV1 {
  const { facts, claims } = snapshot
  const fresh = added.filter(a => !facts.some(f => f.exchangeId === a.exchangeId))
  return {
    ...snapshot,
    facts: [...facts, ...fresh],
    claims: {
      ...claims,
      priorRunGrants: [...(claims.priorRunGrants ?? []), ...fresh.map(f => f.exchangeId)],
    },
  }
}

/** `snapshot` beside the run's own evidence of who outranks its probe actor (unchanged when the run recorded none). */
export function withRunDominance(
  snapshot: KernelInputSnapshotV1,
  { rows, readExchange, isFlipped, readAlone }: RunWireView,
): KernelInputSnapshotV1 {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  const actor = probe?.actorPersona
  if (probe === undefined || !actor || isAnonymousKisFact(snapshot, probe)) return snapshot
  const { origin } = probe
  const others = sameOperationFactsOf(snapshot, probe).filter(
    f => f.actorPersona && f.actorPersona !== actor && !isAnonymousKisFact(snapshot, f),
  )
  const peers = new Set(others.flatMap(f => f.actorPersona ?? []))
  const equals = new Set(
    others.flatMap(f => (isConfiguredEqual(snapshot, f, probe) ? (f.actorPersona ?? []) : [])),
  )
  /**
   * The capsule's own pollution, a grant that is only suspected included: no reviewer weighs the evidence added here. The
   * run's is settled over the ranked capsule (`settleWitnessEffect`).
   */
  const pollutionOf = (s: KernelInputSnapshotV1): string | null => {
    const suspected: string[] = []
    const onSuspected = ({ code }: SuspectedGrantFact): void => void suspected.push(code)
    const windowGrants = { kind: 'shown_to_reviewer', onSuspected } as const
    return statePollutionOf(s, { ...NO_RUN_AUTHORITY, windowGrants })?.code ?? suspected[0] ?? null
  }
  const pollution = pollutionOf(snapshot)
  const read = (ids: readonly string[]): readonly KisFact[] =>
    ids.flatMap(id => readExchange(id) ?? [])
  /**
   * An earlier write on the read's own fork, which never reached the probe, may have changed what it was answered. A write
   * of any other universe may have reached the probe itself, so the capsule already answers for it.
   */
  const movedOnItsFork = (read: KisFact): boolean => {
    if (!ranOnForeignFork(read, [probe])) return false
    const alone = readAlone(read)
    if (alone === null) return true
    const facts = alone.facts.filter(
      f => f.exchangeId === alone.claims.probe || ranOnForeignFork(f, [probe]),
    )
    return pollutionOf({ ...alone, facts }) !== null
  }
  /** The first of `evidence` that makes `holds` true, left out where it was flipped, moved or costs the capsule its verdict. */
  const withFirst = (
    base: KernelInputSnapshotV1,
    evidence: readonly (readonly string[])[],
    holds: (s: KernelInputSnapshotV1) => boolean,
  ): KernelInputSnapshotV1 => {
    if (holds(base)) return base
    for (const ids of evidence) {
      const facts = read(ids)
      if (facts.length < ids.length || isFlipped(facts) || facts.some(movedOnItsFork)) continue
      const next = withRunWideFacts(base, facts)
      if (pollutionOf(next) === pollution && holds(next)) return next
    }
    return base
  }
  // Only a disclosure rests on an equal's denial. Beside a write probe the equal's own writes of the route would stand as
  // grants or as rival causes of the readback delta, and prove nothing.
  const isRead = decodedRequestOf(probe).isReadOperation
  let ranked = snapshot
  for (const peer of peers) {
    const outranks = (s: KernelInputSnapshotV1): boolean => dominatesOnWire(s, peer, probe)
    ranked = withFirst(ranked, rankingPairsOf(rows, origin, peer, actor), outranks)
    if (!isRead || outranks(ranked) || !equals.has(peer)) continue
    // What withholds the peer is attached whatever the run did since: it never opens a review.
    const withheld = [
      ...partitionPairOf(rows, probe, peer),
      ...(rankingPairsOf(rows, origin, actor, peer)[0] ?? []),
    ]
    if (withheld.length > 0) ranked = withRunWideFacts(ranked, read(withheld))
    const own = ownRefusalsOf(rows, origin, actor).map(id => [id])
    ranked = withFirst(ranked, own, s => isRestrictedOnWire(s, probe))
  }
  return ranked
}
