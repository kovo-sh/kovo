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
 * Beside the walks, one capture reads the rows that may name its judged row with no FK declared for it
 * (`softLinkedRowsOf`) and every row referencing the probe actor's own identity rows, so a grant the actor holds is seen
 * even when no FK joins it to the judged row. A third party's data row (`ReadFocus`) is walked for its ancestors alone:
 * the rows referencing it say nothing about the judged row, and the peer's own-row run moves them.
 * An undeclared link is only ever a possible grant: an audit or request log row spelling the judged key looks the same,
 * and every request of the bracket may write one. So a bracket holds the ones standing at its first read (changed or
 * gone later, they move the frame) and one born after it is counted (`softLinksBorn`), never signed as a link. A
 * standing one that only restates the judged row and names nothing of the actor's is the app's own upkeep, which the
 * judged write itself may move: the first read leaves it out (`upkeepRowsOf`), so every later one counts it, and one that
 * finds it moved as no upkeep is answers `undeclared_grant_moved` (`upkeepStands`).
 * A row referencing the actor born after the first read moves the frame as a mid-bracket grant would, unless it only
 * restates one that read held: an app logging its actors' requests adds one inside the probe (`restatedActorRowsOf`).
 * A row referencing the actor that meets the rest by the digits of a date kept as text alone is left out of the first
 * read the same way, on watch (`coincidentActorRowsOf`).
 * Results are merged in located order exactly as the sequential walk did (the first thrown read error
 * or ceiling breach in located order wins), so the rows, links, custody and owner proofs are identical.
 */
import type {
  DbOmittedTable,
  DbRowObservation,
  RowOwnerCustody,
} from '../../host-db-snapshot-log.ts'
import type {
  DbPlant,
  DbRowRef,
  DbRowSelect,
  DbRowSelectOutcome,
  DbSchemaGraph,
} from './db-plant.ts'
import { singlePkOf } from './db-plant-reads.ts'
import {
  canonicalOmitted,
  capturedCustodyWalk,
  classifyDepartedFrontier,
  classifyRowWithFrontier,
  inboundRowsOf,
  softLinkedRowsOf,
  type FrontierRow,
  type ObservedRowTarget,
  type RowFrontierRead,
} from './lab-db-row-frontier.ts'
import {
  observeRow,
  type LiveOwnershipProof,
  type LiveOwnershipResolution,
  type OwnedRowTarget,
} from './lab-db-row-ownership.ts'
import { restatedActorRowsOf } from './lab-db-actor-activity.ts'
import { coincidentActorRowsOf } from './lab-db-coincident-actor-rows.ts'
import { upkeepRowsOf, upkeepStands, type UpkeepRow } from './lab-db-judged-dependents.ts'
import { rowKey } from './lab-db-seed-adoption-fk-walk.ts'

/** One keyed target row as a capture read it whole (`values`: `null` when the key matched no row). */
export interface Located {
  readonly target: OwnedRowTarget | ObservedRowTarget
  readonly columns: readonly [string, ...string[]]
  readonly values: readonly (string | null)[] | null
}

/** What a bracket's first read found beside its judged row: the frontier it held and the upkeep it left out. */
export interface BracketOpening {
  readonly links: readonly DbRowObservation[]
  readonly upkeep: readonly UpkeepRow[]
}

/**
 * What a capture is read for: every row alike, or one bracket's judged row probed by `actor` (a persona handle; one with
 * no live identity row has no rows to read). Every party's identity rows ride the frontier under both.
 */
export type ReadFocus =
  | { readonly kind: 'every_row' }
  | {
      readonly kind: 'judged_row'
      readonly target: DbRowRef
      readonly actor: string
      /** `null`: this is the bracket's first read. */
      readonly opening: BracketOpening | null
    }

/** Each present located row's live custody, the union of their grant frontiers, and each owned row's proof. */
export type Classified = {
  readonly kind: 'classified'
  readonly custody: readonly (RowOwnerCustody | null)[]
  readonly links: readonly DbRowObservation[]
  readonly ownerProofs: ReadonlyMap<string, LiveOwnershipProof>
  /** Every walk's uncovered tables (`FrontierClassification.omitted`), deduplicated and sorted. */
  readonly omitted: readonly DbOmittedTable[]
  /** Rows naming the judged row with no FK declared for it that the bracket's first read did not hold (module doc). */
  readonly softLinksBorn: number
  /** The rows this read left out on watch: upkeep, and coincident rows of the actor (a bracket's first read; else none). */
  readonly upkeep: readonly UpkeepRow[]
}

/** A row the bracket's first read left out moved as a grant would: this read holds no whole frontier. */
export interface UndeclaredGrantMoved {
  readonly kind: 'undeclared_grant_moved'
  readonly table: string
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
    selectMatching: (reqs, signal) => plant.selectMatching(reqs, signal),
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

const norm = (s: string): string => s.trim().toLowerCase()

/**
 * The located rows that are a third party's data under `focus`: claimed for a principal who is neither the actor nor the
 * judged row's owner, of a tenant neither of them is of. An unclaimed row, or a judged row with no claimed owner, leaves
 * nothing provably unrelated.
 */
function thirdPartyRowsOf(
  located: readonly Located[],
  focus: ReadFocus,
  { personas }: LiveOwnershipResolution,
): ReadonlySet<Located> {
  if (focus.kind === 'every_row') return new Set()
  const judged = rowKey(focus.target)
  const owner = located.find(l => rowKey(l.target) === judged)?.target.owner ?? null
  const actor = personas.find(p => norm(p.handle) === norm(focus.actor))
  if (owner === null || actor === undefined) return new Set()
  const near = new Set([owner.tenant, ...(actor.tenant === null ? [] : [actor.tenant])].map(norm))
  const known = new Set([owner.principal, actor.handle].map(norm))
  return new Set(
    located.filter(l => {
      const who = l.target.owner
      return who !== null && !near.has(norm(who.tenant)) && !known.has(norm(who.principal))
    }),
  )
}

/** The probe actor's live identity row, 1:1 facets and tenant roots (none: every row alike, or no resolved identity). */
function actorRowsOf(focus: ReadFocus, resolution: LiveOwnershipResolution): DbRowRef[] {
  if (focus.kind === 'every_row') return []
  const own = [...resolution.anchorsOf].flatMap(([handle, a]) =>
    norm(handle) === norm(focus.actor) && a.kind === 'anchors' ? [...a.own] : [],
  )
  // `own` holds `rowKey`s: `[table, pk]`.
  return own.map(key => {
    const [table, pk] = JSON.parse(key) as [string, string]
    return { table, pk }
  })
}

/** The located rows as read, each gone one as its bracket last saw it. */
const locatedRowsOf = (graph: DbSchemaGraph, located: readonly Located[]): DbRowObservation[] =>
  located.flatMap(({ target, columns, values }) => {
    if (values === null) return 'lastPresent' in target ? [target.lastPresent] : []
    return [observeRow(graph.tables.get(target.table)!, target, columns, values, U6)]
  })

/** The undeclared links a bracket's first read leaves out, by key: upkeep of its judged row (module doc). */
async function upkeepAtOpening(
  plant: DbPlant,
  located: readonly Located[],
  { graph, partyIdentityRows }: LiveOwnershipResolution,
  focus: ReadFocus,
  refs: readonly DbRowRef[],
  [soft, inbound]: readonly [readonly FrontierRow[], readonly FrontierRow[]],
  signal: AbortSignal,
): Promise<ReadonlyMap<string, UpkeepRow>> {
  if (focus.kind === 'every_row' || focus.opening !== null) return new Map()
  const judged = located.find(l => rowKey(l.target) === rowKey(focus.target))
  const values = judged?.values ?? null
  if (judged === undefined || values === null) return new Map()
  const cells = new Map(judged.columns.map((c, i) => [c, values[i] ?? null] as const))
  const own = new Set(refs.map(rowKey))
  const identity = partyIdentityRows.filter(r => own.has(rowKey(r)))
  const actor = { refs, identity, inbound }
  return upkeepRowsOf(plant, graph, { target: focus.target, cells }, actor, soft, signal)
}

/** Classify every present located row live (module doc). Throws the first read failure in located order. */
export async function classifyLocated(
  plant: DbPlant,
  located: readonly Located[],
  resolution: LiveOwnershipResolution,
  signal: AbortSignal,
  focus: ReadFocus,
): Promise<Classified | UndeclaredGrantMoved> {
  const reads = coalescingPlant(plant, seedsOf(resolution.graph, located))
  const custodyOf = capturedCustodyWalk()
  const thirdParty = thirdPartyRowsOf(located, focus, resolution)
  const classify = async (at: Located): Promise<RowFrontierRead | null> => {
    const { target, values } = at
    const reach = thirdParty.has(at) ? 'ancestors' : 'grants'
    if (values !== null)
      return classifyRowWithFrontier(reads, target, resolution, signal, custodyOf, reach)
    if (!('lastPresent' in target)) return null
    return classifyDepartedFrontier(reads, target, resolution, signal, custodyOf, reach)
  }
  const { graph } = resolution
  const omitted: DbOmittedTable[] = []
  const named = focus.kind === 'judged_row' ? [focus.target] : located.map(l => l.target)
  const actorRows = actorRowsOf(focus, resolution)
  const [settled, beside] = await Promise.all([
    Promise.allSettled(located.map(classify)),
    Promise.allSettled([
      softLinkedRowsOf(reads, graph, named, signal, omitted),
      inboundRowsOf(reads, graph, actorRows, signal, omitted),
    ]),
  ])
  const custody: (RowOwnerCustody | null)[] = located.map(() => null)
  const joins = new Map<string, LinkJoin>()
  const ownerProofs = new Map<string, LiveOwnershipProof>()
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
  const [soft, held] = beside
  if (soft.status === 'rejected') throw soft.reason
  if (held.status === 'rejected') throw held.reason
  const opening = focus.kind === 'judged_row' ? focus.opening : null
  const restated =
    opening === null
      ? new Set<string>()
      : await restatedActorRowsOf(
          reads,
          graph,
          [...opening.links, ...opening.upkeep.map(u => u.row)],
          held.value,
          Date.now(),
          signal,
        )
  const stood = opening === null ? null : new Set(opening.links.map(rowKey))
  // A row referencing the actor, or the actor itself, is no other row: reaching it reaches the actor.
  const actorSide = new Set([...actorRows.map(rowKey), ...held.value.map(f => f.key)])
  const standingSoft = soft.value.filter(f => stood === null || stood.has(f.key)).map(f => f.row)
  const coincident = coincidentActorRowsOf(
    graph,
    focus.kind === 'every_row' ? [] : held.value.filter(f => !joins.has(f.key)),
    locatedRowsOf(graph, located),
    [...[...joins.values()].map(j => j.row), ...standingSoft].filter(
      r => !actorSide.has(rowKey(r)),
    ),
    opening === null ? null : new Set(opening.upkeep.map(u => rowKey(u.row))),
  )
  // A row the walks reached too refers to the judged row or an ancestor of it: always held.
  for (const { key, row } of held.value) {
    const leftOut = restated.has(key) || coincident.has(key)
    if (joins.has(key) || !leftOut) joins.set(key, joinLink(joins.get(key), row))
  }
  const besideRows = [soft.value, held.value] as const
  const upkeep = await upkeepAtOpening(
    reads,
    located,
    resolution,
    focus,
    actorRows,
    besideRows,
    signal,
  )
  const now = new Map([...soft.value, ...held.value].map(f => [f.key, f.row] as const))
  const moved = opening?.upkeep.find(u => !upkeepStands(u, now.get(rowKey(u.row))))
  if (moved !== undefined) return { kind: 'undeclared_grant_moved', table: moved.row.table }
  const bracketRows = new Set(located.map(l => rowKey(l.target)))
  let softLinksBorn = 0
  for (const { key, row } of soft.value.filter(f => !coincident.has(f.key)))
    if (stood === null ? !upkeep.has(key) : stood.has(key))
      joins.set(key, joinLink(joins.get(key), row))
    else if (stood !== null && !joins.has(key) && !bracketRows.has(key)) softLinksBorn += 1
  const links = new Map([...joins].map(([k, j]) => [k, settledLink(j)] as const))
  // A frontier row is never also a bracket row (the kernel refuses one row read twice).
  for (const key of bracketRows) links.delete(key)
  const sorted = [...links.values()].sort((a, b) => byText(a.table, b.table) || byText(a.pk, b.pk))
  return {
    kind: 'classified',
    custody,
    links: sorted,
    ownerProofs,
    omitted: canonicalOmitted(omitted),
    softLinksBorn,
    upkeep: opening === null ? [...upkeep.values(), ...coincident.values()] : [],
  }
}
