/**
 * Council 2 M6 (Seam Edge `E12` producer, `layer: runtime`): the host-signed row delta one probe exchange left in the
 * database it was bracketed in, exported read-only for Council 1's Tier-2 judge through `ProveDbMutationWitnessPort`.
 *
 * `captureDbMutationDelta` diffs two host-signed snapshot facts the prove host read around the probe (`sPre` /
 * `sPost`, each already HMAC-verified by its reader) into a `HostDbMutationWitness`: every keyed row the probe inserted,
 * updated or deleted, each changed cell typed by the engine catalog (`valueClass`; `temporal` columns never enter a
 * delta), and the host's owner custody on each side of the row. No text canary is needed: a boolean, enum, counter or
 * `DELETE` is a typed cell / presence change like any other.
 *
 * Fail closed, never partial: a side whose read is not whole, two reads under different catalogs or live ownership
 * planes, or a probe the delta is not bound to, carry NO rows (`truncated` / `refused`). Tables the reads could not cover
 * ride `omittedTables`, and the reader fails closed on any of them. A delta alone never confirms anything: it carries no
 * ownership or control premise of its own.
 *
 * `openDbMutationWitnessLedger` is the run's witness store: each witness is HMAC-signed under a run-scoped host key no
 * reader holds, and `witnessOf` hands out only a witness that still verifies. No I/O: `node:crypto` only.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import type {
  DbMutatedCell,
  DbMutatedRow,
  DbMutationCapture,
  DbMutationUniverse,
  DbOmittedTable,
  DbRowObservation,
  HostDbMutationWitness,
  HostDbRowSnapshotFact,
  ProveDbMutationWitnessPort,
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
 * witness's `ambientTables`. `null`: a read is not whole, so no drift can be ruled out (seal nothing).
 */
export function changedTablesOf(
  before: HostDbRowSnapshotFact,
  after: HostDbRowSnapshotFact,
): readonly string[] | null {
  if (before.capture.kind !== 'complete' || after.capture.kind !== 'complete') return null
  const moved = mutatedRowsOf(before.capture.rows, after.capture.rows).map(r => r.table)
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

/** The delta capture of two reads: whole only when both are whole, under one catalog and one ownership plane. */
function deltaCaptureOf(
  pre: HostDbRowSnapshotFact,
  post: HostDbRowSnapshotFact,
): DbMutationCapture {
  for (const { capture } of [pre, post]) {
    if (capture.kind === 'refused') return { kind: 'refused', reason: capture.reason }
    if (capture.kind === 'truncated')
      return capture.cause === 'count_mismatch'
        ? { kind: 'refused', reason: 'snapshot_count_mismatch' }
        : { kind: 'truncated', cause: capture.cause }
  }
  if (pre.catalogDigest !== post.catalogDigest) return { kind: 'refused', reason: 'catalog_moved' }
  if (pre.ownershipDigest !== post.ownershipDigest)
    return { kind: 'refused', reason: 'ownership_plane_moved' }
  if (!(pre.span.endOrder < post.span.startOrder))
    return { kind: 'refused', reason: 'snapshot_order_reversed' }
  const rows = (f: HostDbRowSnapshotFact) => (f.capture.kind === 'complete' ? f.capture.rows : [])
  return {
    kind: 'complete',
    rows: mutatedRowsOf(rows(pre), rows(post)),
    omittedTables: omittedTablesOf(pre, post),
  }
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

/** The witness's host signature verifies under `signingKey` (constant time; a malformed signature always fails). */
export function verifyHostDbMutationWitness(
  witness: HostDbMutationWitness,
  signingKey: string,
): boolean {
  const sig = witness.hostSignature
  if (typeof sig !== 'string') return false
  // Lowercase 64-hex only: the decoded digest must be 32 bytes AND re-encode to exactly the signature string.
  const got = Buffer.from(sig, 'hex')
  if (got.length !== 32 || got.toString('hex') !== sig) return false
  const expected = Buffer.from(hmacOf(unsignedOf(witness), signingKey), 'hex')
  return timingSafeEqual(expected, got)
}

/** The run's witness store: `seal` signs and keeps one probe's delta, `port` is the read-only view Council 1 reads. */
export interface DbMutationWitnessLedger {
  seal(input: DbMutationDeltaInput): HostDbMutationWitness
  readonly port: ProveDbMutationWitnessPort
}

/**
 * One run's witness ledger (bounded by the run's bracketed probes: one witness per probe exchange, a re-seal of the
 * same probe replaces its earlier witness). Its HMAC key is minted here and never leaves the ledger.
 */
export function openDbMutationWitnessLedger(): DbMutationWitnessLedger {
  const signingKey = randomBytes(32).toString('hex')
  const byProbe = new Map<string, HostDbMutationWitness>()
  return {
    seal: input => {
      const witness = captureDbMutationDelta(input, signingKey)
      byProbe.set(witness.probeExchangeId, witness)
      return witness
    },
    port: {
      kind: 'bound',
      witnessOf: probeExchangeId => {
        const witness = byProbe.get(probeExchangeId)
        return witness !== undefined && verifyHostDbMutationWitness(witness, signingKey)
          ? witness
          : null
      },
    },
  }
}
