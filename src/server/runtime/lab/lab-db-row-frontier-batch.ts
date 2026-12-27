/**
 * RECALL-UNLOCK W2-3: one DB row snapshot capture's batched live classification (`layer: runtime`, extracted from
 * `db-row-snapshot.ts`). Every present located row is classified by the ONE live custody + grant frontier walk
 * (`classifyRowWithFrontier`, unchanged), all rows concurrently over a capture-scoped coalescing view of the plant:
 *   - the capture's own whole-row reads (`Located`: the same sorted catalog columns by the same single-column primary
 *     key) seed the view, so no target row is selected a second time;
 *   - every `selectRows` request issued while the concurrent walks drain one turn of the event loop rides ONE engine
 *     read (ancestor and inbound-FK levels of every target batched together), and a request already answered within
 *     the capture (a shared FK ancestor, a party identity row) is answered from that same read.
 * The view lives for ONE capture only: every later capture re-reads every row live, so a mid-bracket mutation is
 * always observed. A row the capture found gone whose bracket read it present before (`ObservedRowTarget`) keeps its
 * surviving frontier: the same walk from its last present cells, every link read live.
 * Results are merged in located order exactly as the sequential walk did (the first thrown read error
 * or ceiling breach in located order wins), so the rows, links, custody and owner proofs are identical.
 */
import type {
  DbOmittedTable,
  DbRowObservation,
  RowOwnerCustody,
} from '../../host-db-snapshot-log.ts'
import type { DbPlant, DbRowSelect, DbRowSelectOutcome, DbSchemaGraph } from './db-plant.ts'
import { singlePkOf } from './db-plant-reads.ts'
import {
  canonicalOmitted,
  capturedCustodyWalk,
  classifyDepartedFrontier,
  classifyRowWithFrontier,
  type ObservedRowTarget,
  type RowFrontierRead,
} from './lab-db-row-frontier.ts'
import type {
  LiveOwnershipProof,
  LiveOwnershipResolution,
  OwnedRowTarget,
} from './lab-db-row-ownership.ts'
import { rowKey } from './lab-db-seed-adoption-fk-walk.ts'

/** One keyed target row as a capture read it whole (`values`: `null` when the key matched no row). */
export interface Located {
  readonly target: OwnedRowTarget | ObservedRowTarget
  readonly columns: readonly [string, ...string[]]
  readonly values: readonly (string | null)[] | null
}

/** Each present located row's live custody, the union of their grant frontiers, and each owned row's proof. */
export type Classified = {
  readonly kind: 'classified'
  readonly custody: readonly (RowOwnerCustody | null)[]
  readonly links: readonly DbRowObservation[]
  readonly ownerProofs: ReadonlyMap<string, LiveOwnershipProof>
  /** Every walk's uncovered tables (`FrontierClassification.omitted`), deduplicated and sorted. */
  readonly omitted: readonly DbOmittedTable[]
}

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const selectKey = (r: DbRowSelect): string => JSON.stringify([r.table, r.key, r.columns])

interface Waiting {
  readonly req: DbRowSelect
  readonly resolve: (o: DbRowSelectOutcome) => void
  readonly reject: (err: unknown) => void
}

/**
 * `plant` with `selectRows` coalesced (module doc): requests issued before the next event-loop turn share ONE engine
 * read per signal, each distinct request is read once per view, and `seeded` answers are never re-read. A failed or
 * miscounted engine read rejects every request it carried (fail closed). Every other member delegates unchanged.
 */
function coalescingPlant(plant: DbPlant, seeded: ReadonlyMap<string, DbRowSelectOutcome>): DbPlant {
  const answered = new Map<string, Promise<DbRowSelectOutcome>>(
    [...seeded].map(([k, o]) => [k, Promise.resolve(o)] as const),
  )
  const pending = new Map<AbortSignal, Waiting[]>()
  const flush = (): void => {
    const batches = [...pending]
    pending.clear()
    for (const [signal, waiting] of batches) {
      plant
        .selectRows(
          waiting.map(w => w.req),
          signal,
        )
        .then(
          outs => {
            if (outs.length !== waiting.length) {
              const err = new Error('row ownership: select count mismatch')
              for (const w of waiting) w.reject(err)
              return
            }
            for (const [i, w] of waiting.entries()) w.resolve(outs[i]!)
          },
          (err: unknown) => {
            for (const w of waiting) w.reject(err)
          },
        )
    }
  }
  const selectRows = (
    reqs: readonly DbRowSelect[],
    signal: AbortSignal,
  ): Promise<DbRowSelectOutcome[]> =>
    Promise.all(
      reqs.map(req => {
        const key = selectKey(req)
        const known = answered.get(key)
        if (known !== undefined) return known
        const out = new Promise<DbRowSelectOutcome>((resolve, reject) => {
          const queue = pending.get(signal) ?? []
          if (pending.size === 0) setImmediate(flush)
          queue.push({ req, resolve, reject })
          pending.set(signal, queue)
        })
        answered.set(key, out)
        return out
      }),
    )
  return {
    labProvenance: plant.labProvenance,
    introspect: signal => plant.introspect(signal),
    catalogState: signal => plant.catalogState(signal),
    checkForeignKeys: signal => plant.checkForeignKeys(signal),
    plant: (req, signal) => plant.plant(req, signal),
    insertOwned: (reqs, signal) => plant.insertOwned(reqs, signal),
    readback: (cell, signal) => plant.readback(cell, signal),
    lookupKeys: (reqs, signal) => plant.lookupKeys(reqs, signal),
    lookupContainingKeys: (reqs, signal) => plant.lookupContainingKeys(reqs, signal),
    selectRows,
    scanRows: (reqs, signal) => plant.scanRows(reqs, signal),
    scanDigestRows: (reqs, signal) => plant.scanDigestRows(reqs, signal),
    readSnapshot: (signal, body) => plant.readSnapshot(signal, body),
    raiseSequenceFloors: (floorBase, signal) => plant.raiseSequenceFloors(floorBase, signal),
    deletePlantedRows: (rows, signal) => plant.deletePlantedRows(rows, signal),
  }
}

/** The capture's own whole-row reads as the frontier walk would request them (keyed by `selectKey`). */
function seedsOf(
  graph: DbSchemaGraph,
  located: readonly Located[],
): Map<string, DbRowSelectOutcome> {
  const seeds = new Map<string, DbRowSelectOutcome>()
  for (const l of located) {
    const keyColumn = singlePkOf(graph, l.target.table)
    if (keyColumn === null) continue
    const key = [[keyColumn, l.target.pk]] as const
    const req = { table: l.target.table, key, columns: l.columns }
    seeds.set(selectKey(req), { kind: 'rows', rows: l.values === null ? [] : [l.values] })
  }
  return seeds
}

/** Every target walk's copy of one frontier row, folded order-independently (`joinLink`, `settledLink`). */
interface LinkJoin {
  readonly row: DbRowObservation
  readonly owned: Map<string, DbRowObservation>
  readonly unowned: Map<string, DbRowObservation>
}

const U6: RowOwnerCustody = { kind: 'owner_fk_unproven', reason: 'U6' }
const custodyKey = (o: RowOwnerCustody): string =>
  o.kind === 'owned'
    ? JSON.stringify([o.kind, o.principal, o.tenant])
    : JSON.stringify(o.kind === 'owner_fk_unproven' ? [o.kind, o.reason] : [o.kind])

/** Fold one walk's copy into the row's join: a set union, so commutative and idempotent in walk order. */
function joinLink(prior: LinkJoin | undefined, next: DbRowObservation): LinkJoin {
  const j = prior ?? { row: next, owned: new Map(), unowned: new Map() }
  const k = custodyKey(next.owner)
  if (next.owner.kind === 'owned') j.owned.set(k, next)
  else if (k !== custodyKey(U6)) j.unowned.set(k, next)
  return j
}

/**
 * One frontier row several targets' walks read: a live-attested `owned` custody (`classifyFrontierSiblings`) is never
 * erased by another walk's unclassified (`U6`) or refused copy; two walks naming different owners leave it unproven
 * (`U6`, absorbing whatever the walk order). With no `owned` copy, one distinct classified custody stands; none or
 * several disagreeing ones leave it `U6` (fail closed).
 */
function settledLink(j: LinkJoin): DbRowObservation {
  const [owned, ...moreOwned] = j.owned.values()
  if (owned !== undefined) return moreOwned.length === 0 ? owned : { ...owned, owner: U6 }
  const [unowned, ...moreUnowned] = j.unowned.values()
  return unowned !== undefined && moreUnowned.length === 0 ? unowned : { ...j.row, owner: U6 }
}

/** Classify every present located row live (module doc). Throws the first read failure in located order. */
export async function classifyLocated(
  plant: DbPlant,
  located: readonly Located[],
  resolution: LiveOwnershipResolution,
  signal: AbortSignal,
): Promise<Classified> {
  const reads = coalescingPlant(plant, seedsOf(resolution.graph, located))
  const custodyOf = capturedCustodyWalk()
  const classify = async ({ target, values }: Located): Promise<RowFrontierRead | null> => {
    if (values !== null)
      return classifyRowWithFrontier(reads, target, resolution, signal, custodyOf)
    if (!('lastPresent' in target)) return null
    return classifyDepartedFrontier(reads, target, resolution, signal, custodyOf)
  }
  const settled = await Promise.allSettled(located.map(classify))
  const custody: (RowOwnerCustody | null)[] = located.map(() => null)
  const joins = new Map<string, LinkJoin>()
  const ownerProofs = new Map<string, LiveOwnershipProof>()
  const omitted: DbOmittedTable[] = []
  for (const [at, s] of settled.entries()) {
    if (s.status === 'rejected') throw s.reason
    const c = s.value
    if (c === null) continue
    // The capture read this row present in the same snapshot: any other answer now is a host read breach.
    if (c.kind !== 'classified')
      throw new Error(`row ownership: ${located[at]!.target.table} located row re-read ${c.kind}`)
    omitted.push(...c.omitted)
    // A gone row has a frontier but no custody and no owner proof of its own.
    if (located[at]!.values !== null) {
      custody[at] = c.custody.owner
      if (c.custody.kind === 'owned') ownerProofs.set(rowKey(located[at]!.target), c.custody.proof)
    }
    for (const r of c.links) joins.set(rowKey(r), joinLink(joins.get(rowKey(r)), r))
  }
  const links = new Map([...joins].map(([k, j]) => [k, settledLink(j)] as const))
  // A frontier row is never also a bracket row (the kernel refuses one row read twice).
  for (const l of located) links.delete(rowKey(l.target))
  const sorted = [...links.values()].sort((a, b) => byText(a.table, b.table) || byText(a.pk, b.pk))
  return {
    kind: 'classified',
    custody,
    links: sorted,
    ownerProofs,
    omitted: canonicalOmitted(omitted),
  }
}
