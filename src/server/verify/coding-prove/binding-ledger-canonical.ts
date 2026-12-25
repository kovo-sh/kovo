/**
 * The canonical form of a sealed host binding ledger (`layer: verify`, pure): the deterministic host order of its
 * entries and principals, and the deep freeze. The live producer (`prove-binding-ledger.ts`) seals into it and the KIS
 * reader (`kernel-input-snapshot.ts`) re-seals a recorded ledger into it, so live and replay carry the identical value.
 *
 * A type-only-import leaf: every replay process and worker thread loads the KIS reader, and the producer's own graph
 * (request decoding, the TypeScript compiler, the broker) is about 470 modules no replay runs.
 */
import type {
  BindingLedgerEntry,
  BindingObservation,
  SealedBindingPrincipal,
  SealedHostBindingLedger,
} from '../../kernel/support/binding-ledger-types.ts'

/** Rank of an observation at one anchor: causes (creates, lineage) before what they justify. */
const KIND_RANK: Readonly<Record<BindingObservation['kind'], number>> = {
  owner_create: 0,
  id_lineage: 1,
  owner_readback: 2,
  bracket_span: 3,
  containment_edge: 4,
  planted_row_custody: 5,
  db_create_span: 6,
}

export const compareEntries = (a: BindingLedgerEntry, b: BindingLedgerEntry): number => {
  const order =
    a.anchor.doneOrder - b.anchor.doneOrder ||
    a.anchor.sentOrder - b.anchor.sentOrder ||
    KIND_RANK[a.observation.kind] - KIND_RANK[b.observation.kind]
  if (order !== 0) return order
  const ka = JSON.stringify(a.observation)
  const kb = JSON.stringify(b.observation)
  return ka < kb ? -1 : ka > kb ? 1 : 0
}

export function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value)
    for (const v of Object.values(value)) deepFreeze(v)
  }
  return value
}

export const comparePrincipals = (a: SealedBindingPrincipal, b: SealedBindingPrincipal): number =>
  a.span.sentOrder - b.span.sentOrder ||
  a.span.doneOrder - b.span.doneOrder ||
  (a.span.exchangeId < b.span.exchangeId ? -1 : a.span.exchangeId > b.span.exchangeId ? 1 : 0)

/** A recorded sealed ledger (KIS capsule) re-sealed into the live seal's canonical host order, deep-frozen. */
export function resealHostBindingLedger(
  recorded: SealedHostBindingLedger,
): SealedHostBindingLedger {
  const { entries, refusals, principals } = structuredClone(recorded)
  return deepFreeze({
    entries: [...entries].sort(compareEntries),
    refusals: [...refusals],
    principals: [...principals].sort(comparePrincipals),
  })
}
