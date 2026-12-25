/**
 * Run-level wire dominance: a capsule records one round, so the exchanges that rank its principals (`dominatesOnWire`)
 * usually sit elsewhere in the run. This attaches the one pair of recorded reads that ranks each same-operation principal
 * above the probe actor. The pair rides as uncited run-wide exchanges (`claims.priorRunGrants`): it is no control of the
 * round, and a reviewer's case file never lists it. Pure over the decoded run rows; the caller reads whole exchanges.
 */
import { statePollutionOf } from '../policy-corroboration/state-pollution.ts'
import {
  dominatesOnWire,
  isAnonymousKisFact,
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
}

const isPolicyRefusal = (r: RunWireSummary): boolean =>
  r.reading === 'refused_document' || (r.reading === 'refused' && r.status === 403)

/** The run's object-free reads that served `peer` and refused `actor`, never the reverse, one pair per operation. */
function rankingPairsOf(
  rows: readonly RunWireSummary[],
  origin: string,
  peer: string,
  actor: string,
): readonly (readonly [served: string, refused: string])[] {
  const reads = rows.filter(r => r.origin === origin && r.isReadOperation && r.namesNoObject)
  const by = (who: string, holds: (r: RunWireSummary) => boolean): readonly RunWireSummary[] =>
    reads.filter(r => r.personaHandle === who && holds(r))
  const served = (r: RunWireSummary): boolean => r.reading === 'served'
  const [peerServed, peerRefused] = [by(peer, served), by(peer, isPolicyRefusal)]
  const [actorServed, actorRefused] = [by(actor, served), by(actor, isPolicyRefusal)]
  const pairs = new Map<string, readonly [string, string]>()
  for (const refused of actorRefused) {
    const { operationKey, target } = refused
    const onOperation = (r: RunWireSummary): boolean => r.operationKey === operationKey
    if (actorServed.some(onOperation) && peerRefused.some(onOperation)) continue
    const win = peerServed.find(r => onOperation(r) && r.target.document === target.document)
    if (win !== undefined && !pairs.has(operationKey)) pairs.set(operationKey, [win.id, refused.id])
  }
  return [...pairs.values()]
}

/** The capsule with the pair attached. */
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
  { rows, readExchange, isFlipped }: RunWireView,
): KernelInputSnapshotV1 {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  const actor = probe?.actorPersona
  if (probe === undefined || !actor || isAnonymousKisFact(snapshot, probe)) return snapshot
  const peers = new Set(
    sameOperationFactsOf(snapshot, probe).flatMap(f =>
      f.actorPersona && f.actorPersona !== actor && !isAnonymousKisFact(snapshot, f)
        ? [f.actorPersona]
        : [],
    ),
  )
  const pollution = statePollutionOf(snapshot)
  let ranked = snapshot
  for (const peer of peers) {
    if (dominatesOnWire(ranked, peer, probe)) continue
    for (const ids of rankingPairsOf(rows, probe.origin, peer, actor)) {
      const pair = ids.flatMap(id => readExchange(id) ?? [])
      if (pair.length < ids.length || isFlipped(pair)) continue
      const next = withRunWideFacts(ranked, pair)
      // Evidence of rank never costs the capsule its own verdict: a pair that reads as a grant is left out.
      if (statePollutionOf(next) !== pollution || !dominatesOnWire(next, peer, probe)) continue
      ranked = next
      break
    }
  }
  return ranked
}
