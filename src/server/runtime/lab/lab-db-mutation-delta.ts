/**
 * Council 2 M6 (Seam Edge `E12` producer, `layer: runtime`): the host-signed row delta one probe exchange left in the
 * database it was bracketed in.
 *
 * `captureDbMutationDelta` diffs two host-signed snapshot facts the prove host read around the probe (`sPre` /
 * `sPost`, each already HMAC-verified by its reader) into a `HostDbMutationWitness`: every keyed row the probe inserted,
 * updated or deleted, each changed cell typed by the engine catalog (`valueClass`; `temporal` columns never enter a
 * delta), and the host's owner custody on each side of the row. No text canary is needed: a boolean, enum, counter or
 * `DELETE` is a typed cell / presence change like any other. The delta covers each read's bracket rows and its grant
 * frontier (`links`: a child comment inserted under the row's project). A frontier is a walk, not a table scan: a link
 * only one read holds was written by the probe (inserted, deleted, or its own FK moved into or out of the frontier)
 * only when both reads walked the same ancestor chain. When the probe's own write widened that chain (an audit FK now
 * names the actor) or moved the live ownership plane, no frontier row is comparable: the delta then holds the changed
 * bracket rows alone (each read by its exact key on both sides), and is refused when none changed. A chain that lost an
 * ancestor (a re-parented row, a deleted parent) is always refused (`frontier_moved`).
 *
 * Fail closed: a side whose read is not whole, two reads under different catalogs or out of order, or a probe the delta
 * is not bound to, carry NO rows (`truncated` / `refused`). Tables the reads could not cover
 * ride `omittedTables`, and the reader fails closed on any of them. A delta alone never confirms anything: it carries no
 * ownership or control premise of its own.
 *
 * `openDbMutationWitnessLedger` is the run's witness sealer: each witness is HMAC-signed under a run-scoped host key no
 * caller holds. It keeps no store and exposes no read port: a store and a read-only view land together with their first
 * production reader, never ahead of it. No I/O: `node:crypto` only.
 */
import { createHash, createHmac, randomBytes } from 'node:crypto'
import type {
  DbMutatedCell,
  DbMutatedRow,
  DbMutationCapture,
  DbMutationUniverse,
  DbOmittedTable,
  DbRowObservation,
  HostDbMutationWitness,
  HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'

/** Everything the host knows about one bracketed probe beyond its two snapshot reads. */
export interface DbMutationDeltaInput {
  readonly probeExchangeId: string
  readonly universe: DbMutationUniverse
  readonly stateIsolation: HostDbMutationWitness['stateIsolation']
  readonly attribution: HostDbMutationWitness['attribution']
  /** The read right before the probe was sent and the read right after it completed. */
  readonly pre: HostDbRowSnapshotFact
  readonly post: HostDbRowSnapshotFact
  /** Tables the host saw change without the probe's cause (a reader fails closed on any changed row in one). */
  readonly ambientTables: readonly string[]
}

type UnsignedWitness = Omit<HostDbMutationWitness, 'hostSignature'>

/** Canonical JSON: object keys sorted, `undefined` members dropped, array order kept. */
function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  const entries = Object.entries(value).filter(([, v]) => v !== undefined)
  entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(',')}}`
}

const ROW_ABSENT = { kind: 'row_absent' } as const
const rowKeyOf = (r: Pick<DbRowObservation, 'table' | 'pk'>): string =>
  JSON.stringify([r.table, r.pk])

/** The changed, non-temporal cells between two present rows (or one present row against an absent side). */
function changedCellsOf(
  before: DbRowObservation | null,
  after: DbRowObservation | null,
): DbMutatedCell[] {
  const columns = new Map<string, DbMutatedCell>()
  const sides = [
    ['before', before],
    ['after', after],
  ] as const
  for (const [side, row] of sides)
    for (const cell of row?.cells ?? []) {
      if (cell.valueClass === 'temporal') continue
      const known = columns.get(cell.column) ?? {
        column: cell.column,
        valueClass: cell.valueClass,
        before: ROW_ABSENT,
        after: ROW_ABSENT,
      }
      columns.set(cell.column, { ...known, valueClass: cell.valueClass, [side]: cell.value })
    }
  return [...columns.values()]
    .filter(c => canonicalJson(c.before) !== canonicalJson(c.after))
    .sort((a, b) => (a.column < b.column ? -1 : a.column > b.column ? 1 : 0))
}

type CompleteCapture = Extract<HostDbRowSnapshotFact['capture'], { kind: 'complete' }>

/** Every row a whole read observed: its bracket rows and their grant frontier (disjoint). */
const observedRowsOf = (c: CompleteCapture): DbRowObservation[] => [...c.rows, ...(c.links ?? [])]

/**
 * The present rows `at` walked its frontier around: the bracket rows and their declared-FK ancestors. A bracket row
 * gone from `at` is walked from the cells `earlier` read it with, as the host's own walk does.
 */
function chainOf(at: CompleteCapture, earlier: CompleteCapture): Set<string> {
  const [present, before] = [presentRowsOf(observedRowsOf(at)), presentRowsOf(earlier.rows)]
  const chain = new Set<string>()
  const walk = at.rows.flatMap(r => present.get(rowKeyOf(r)) ?? before.get(rowKeyOf(r)) ?? [])
  for (const row of walk) {
    const key = rowKeyOf(row)
    if (chain.has(key)) continue
    chain.add(key)
    for (const { table, column, refTable } of at.fkEdges ?? []) {
      if (table !== row.table) continue
      const value = row.cells.find(c => c.column === column)?.value
      if (value?.kind !== 'text') continue
      const parent = present.get(rowKeyOf({ table: refTable, pk: value.spelling }))
      if (parent !== undefined) walk.push(parent)
    }
  }
  return chain
}

/**
 * How the ancestor chain moved between two reads whose links differ (module doc): `same` (also when the links hold the
 * same keys), `widened` (every earlier ancestor still walked, plus new ones), or `lost` (an earlier ancestor is gone).
 */
function chainMoveOf(pre: CompleteCapture, post: CompleteCapture): 'same' | 'widened' | 'lost' {
  const [before, after] = [presentRowsOf(pre.links ?? []), presentRowsOf(post.links ?? [])]
  if (before.size === after.size && [...before.keys()].every(k => after.has(k))) return 'same'
  const [walkedPre, walkedPost] = [chainOf(pre, pre), chainOf(post, pre)]
  if ([...walkedPre].some(k => !walkedPost.has(k))) return 'lost'
  return walkedPre.size === walkedPost.size ? 'same' : 'widened'
}

/** The rows a whole read observed present, by `(table, pk)`. */
function presentRowsOf(rows: readonly DbRowObservation[]): Map<string, DbRowObservation> {
  return new Map(rows.filter(r => r.presence === 'present').map(r => [rowKeyOf(r), r]))
}

/** Every keyed row whose presence or a non-temporal cell differs between the two whole reads. */
function mutatedRowsOf(
  pre: readonly DbRowObservation[],
  post: readonly DbRowObservation[],
): DbMutatedRow[] {
  const [before, after] = [presentRowsOf(pre), presentRowsOf(post)]
  const keys = [...new Set([...before.keys(), ...after.keys()])].sort()
  return keys.flatMap((key): DbMutatedRow[] => {
    const [b, a] = [before.get(key) ?? null, after.get(key) ?? null]
    const row = (a ?? b)!
    const changedCells = changedCellsOf(b, a)
    const mutation = b === null ? 'inserted' : a === null ? 'deleted' : 'updated'
    if (mutation === 'updated' && changedCells.length === 0) return []
    const absentOwner = { kind: 'no_owner_fk' } as const
    return [
      {
        table: row.table,
        pk: row.pk,
        mutation,
        beforeOwner: b?.owner ?? absentOwner,
        afterOwner: a?.owner ?? absentOwner,
        changedCells,
      },
    ]
  })
}

/**
 * The tables whose rows moved between two whole reads that no probe sat between (a bracket's control window): the
 * witness's `ambientTables`, frontier rows included (a link only one read holds counts, whatever moved it).
 * `null`: a read is not whole, so no drift can be ruled out (seal nothing).
 */
export function changedTablesOf(
  before: HostDbRowSnapshotFact,
  after: HostDbRowSnapshotFact,
): readonly string[] | null {
  if (before.capture.kind !== 'complete' || after.capture.kind !== 'complete') return null
  const moved = mutatedRowsOf(observedRowsOf(before.capture), observedRowsOf(after.capture)).map(
    r => r.table,
  )
  return [...new Set(moved)].sort()
}

/** Tables either read could not cover, once each (sorted). */
function omittedTablesOf(
  pre: HostDbRowSnapshotFact,
  post: HostDbRowSnapshotFact,
): DbOmittedTable[] {
  const all = [pre, post].flatMap(f =>
    f.capture.kind === 'complete' ? (f.capture.omittedTables ?? []) : [],
  )
  const byKey = new Map(all.map(t => [`${t.table}\0${t.reason}`, t]))
  return [...byKey.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, t]) => t)
}

/** The row-free delta of a read that is not whole. */
function unwholeCaptureOf(
  c: Exclude<HostDbRowSnapshotFact['capture'], CompleteCapture>,
): DbMutationCapture {
  if (c.kind === 'refused') return { kind: 'refused', reason: c.reason }
  return c.cause === 'count_mismatch'
    ? { kind: 'refused', reason: 'snapshot_count_mismatch' }
    : { kind: 'truncated', cause: c.cause }
}

/**
 * Every bracket row that differs between two whole reads, frontier rows excluded: each was read by its exact key on both
 * sides, so a moved frontier walk never makes one up.
 */
export const bracketMutationsOf = (
  before: CompleteCapture,
  after: CompleteCapture,
): readonly DbMutatedRow[] => mutatedRowsOf(before.rows, after.rows)

/** The delta capture of two whole reads under one catalog: bracket rows alone once the frame moved (module doc). */
function deltaCaptureOf(
  pre: HostDbRowSnapshotFact,
  post: HostDbRowSnapshotFact,
): DbMutationCapture {
  const [before, after] = [pre.capture, post.capture]
  if (before.kind !== 'complete') return unwholeCaptureOf(before)
  if (after.kind !== 'complete') return unwholeCaptureOf(after)
  if (pre.catalogDigest !== post.catalogDigest) return { kind: 'refused', reason: 'catalog_moved' }
  if (!(pre.span.endOrder < post.span.startOrder))
    return { kind: 'refused', reason: 'snapshot_order_reversed' }
  const chain = chainMoveOf(before, after)
  if (chain === 'lost') return { kind: 'refused', reason: 'frontier_moved' }
  const planeMoved = pre.ownershipDigest !== post.ownershipDigest
  const omittedTables = omittedTablesOf(pre, post)
  if (!planeMoved && chain === 'same') {
    const rows = mutatedRowsOf(observedRowsOf(before), observedRowsOf(after))
    return { kind: 'complete', rows, omittedTables }
  }
  const rows = bracketMutationsOf(before, after)
  if (rows.length === 0)
    return { kind: 'refused', reason: planeMoved ? 'ownership_plane_moved' : 'frontier_moved' }
  return { kind: 'complete', rows, omittedTables }
}

const hmacOf = (unsigned: UnsignedWitness, signingKey: string): string =>
  createHmac('sha256', signingKey).update(canonicalJson(unsigned), 'utf8').digest('hex')

/** Exactly the signed members (a caller's extra members never ride into the HMAC). */
const unsignedOf = (w: UnsignedWitness): UnsignedWitness => ({
  witnessId: w.witnessId,
  probeExchangeId: w.probeExchangeId,
  universe: w.universe,
  stateIsolation: w.stateIsolation,
  attribution: w.attribution,
  catalogDigest: w.catalogDigest,
  ownershipDigest: w.ownershipDigest,
  ambientTables: w.ambientTables,
  capture: w.capture,
})

/** Seal one probe's `(pre, post)` row delta as a host-signed witness (module doc). */
export function captureDbMutationDelta(
  input: DbMutationDeltaInput,
  signingKey: string,
): HostDbMutationWitness {
  const { pre, post } = input
  const witnessId = createHash('sha256')
    .update(canonicalJson([input.probeExchangeId, pre.snapshotId, post.snapshotId]), 'utf8')
    .digest('hex')
  const unsigned = unsignedOf({
    witnessId,
    probeExchangeId: input.probeExchangeId,
    universe: input.universe,
    stateIsolation: input.stateIsolation,
    attribution: input.attribution,
    catalogDigest: post.catalogDigest,
    ownershipDigest: post.ownershipDigest ?? '',
    ambientTables: [...new Set(input.ambientTables)].sort(),
    capture: deltaCaptureOf(pre, post),
  })
  return { ...unsigned, hostSignature: hmacOf(unsigned, signingKey) }
}

/** The run's witness sealer: `seal` signs one probe's delta under the run's host key and returns the witness. */
export interface DbMutationWitnessLedger {
  seal(input: DbMutationDeltaInput): HostDbMutationWitness
}

/** One run's witness sealer. Its HMAC key is minted here and never leaves the ledger. */
export function openDbMutationWitnessLedger(): DbMutationWitnessLedger {
  const signingKey = randomBytes(32).toString('hex')
  return { seal: input => captureDbMutationDelta(input, signingKey) }
}
