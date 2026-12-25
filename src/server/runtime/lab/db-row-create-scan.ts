/**
 * DB-BINDING S2: the owner-create span's two host-side key reads of the lab databases (`layer: runtime`), split out of
 * `db-row-snapshot.ts` (the keyed row snapshot reader whose canary locate both reads ride). Both cover every database
 * holding a table (`CreatePlant`): a server's sibling databases are all candidates until the create lands.
 *  - pre-create (`captureCreatePreSnapshot`): the canary in NO row of any database yet and, per database, the live owner
 *    plane and every single-key table's keys (`scanSinglePkKeys`: the create's table is unknown until it lands). A
 *    database whose own read fails is dropped, never fatal while another one resolves;
 *  - post-create (`captureCreatePostSnapshot`): the canary's ONE row `(T, K)` across all of them under the
 *    `any_in_one_row` cell policy (one fresh row may carry it in several cells; an all-owned set no FK dominance settles
 *    narrows only to the ONE row whose key the create's own response minted, `created_wire_key`), then, on that row's
 *    database only,
 *    `T`'s keys plus a keyed point lookup of `K` in every other single-key table (`scanCreatedRowKeys`). A refused
 *    location returns at once (`unlocated`) and scans no key, so an ambiguous / in-place / absent create never pays a
 *    whole-database key scan.
 * The span diffs the two key maps on the rows the targeted post read names (`T`'s fresh keys, `K` in another table), so
 * the targeted read names exactly the targets a whole-database post scan would. Every read error fails closed to a
 * typed `refused` / `truncated` read (an aborted read: `read_aborted`); keys only, so no row ceiling applies. Never
 * branches on a route, database, table or column name.
 */
import type { DbPlant, DbSchemaGraph } from './db-plant.ts'
import { singlePkOf, unreadableTablesOf } from './db-plant-reads.ts'
import { resolveLiveRowOwnership } from './lab-db-row-ownership.ts'
import {
  locateDbCanaries,
  locateDbCanariesOnPlants,
  type CanaryLocation,
  type DbCanary,
  type DbCreatePostCanary,
  type DbCreatePostRead,
  type DbCreatePreRead,
  type DbKeyScan,
  type DbKeyScanFailure,
  type DbSnapshotOwnershipContext,
  type PrePlantRead,
} from './db-row-snapshot.ts'

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** Every single-key table of `graph` with its key column, in table order. */
const singleKeyTablesOf = (graph: DbSchemaGraph): { table: string; key: string }[] =>
  [...graph.tables.keys()].sort(byText).flatMap(table => {
    const key = singlePkOf(graph, table)
    return key === null ? [] : [{ table, key }]
  })

/** One batched keys-only scan of every single-key table of `graph` (see {@link DbKeyScan}); never throws. */
async function scanSinglePkKeys(
  plant: DbPlant,
  graph: DbSchemaGraph,
  signal: AbortSignal,
): Promise<DbKeyScan> {
  const unreadable = unreadableTablesOf(graph)
  if (unreadable !== null) return { kind: 'refused', reason: unreadable }
  const scans = singleKeyTablesOf(graph).map(t => ({
    table: t.table,
    columns: [t.key] as [string],
  }))
  try {
    const outs = await plant.scanRows(scans, signal)
    if (outs.length !== scans.length) return { kind: 'truncated', cause: 'count_mismatch' }
    const keys = new Map<string, ReadonlySet<string>>()
    for (const [i, scan] of scans.entries()) {
      const out = outs[i]!
      if (out.kind === 'refused') return { kind: 'refused', reason: `${out.reason}:${scan.table}` }
      const held = new Set<string>()
      for (const [pk] of out.rows) {
        if (pk === null || pk === undefined || held.has(pk))
          return { kind: 'refused', reason: `row_unkeyed:${scan.table}` }
        held.add(pk)
      }
      keys.set(scan.table, held)
    }
    return { kind: 'complete', keys }
  } catch (err) {
    if (signal.aborted) return { kind: 'truncated', cause: 'read_aborted' }
    return { kind: 'refused', reason: `read_failed: ${errText(err)}` }
  }
}

/**
 * The located row's key reads (module doc): every key of `row.table` (one whole-table keys scan), and `row.pk` looked up
 * by key in every other single-key table (the set holds `row.pk` only when that table has a row under it). A key cell
 * that reads back other than `row.pk`, a repeated or null key, or a refused read fails closed. Never throws.
 */
async function scanCreatedRowKeys(
  plant: DbPlant,
  graph: DbSchemaGraph,
  row: Extract<CanaryLocation, { readonly kind: 'row' }>,
  signal: AbortSignal,
): Promise<DbKeyScan> {
  const unreadable = unreadableTablesOf(graph)
  if (unreadable !== null) return { kind: 'refused', reason: unreadable }
  const own = singlePkOf(graph, row.table)
  if (own === null) return { kind: 'refused', reason: `no_single_primary_key:${row.table}` }
  const others = singleKeyTablesOf(graph).filter(t => t.table !== row.table)
  try {
    const [scanned, looked] = await Promise.all([
      plant.scanRows([{ table: row.table, columns: [own] }], signal),
      others.length === 0
        ? []
        : plant.selectRows(
            others.map(t => ({ table: t.table, keyColumn: t.key, key: row.pk, columns: [t.key] })),
            signal,
          ),
    ])
    const [mine] = scanned
    if (scanned.length !== 1 || mine === undefined || looked.length !== others.length)
      return { kind: 'truncated', cause: 'count_mismatch' }
    if (mine.kind === 'refused') return { kind: 'refused', reason: `${mine.reason}:${row.table}` }
    const held = new Set<string>()
    for (const [pk] of mine.rows) {
      if (pk === null || pk === undefined || held.has(pk))
        return { kind: 'refused', reason: `row_unkeyed:${row.table}` }
      held.add(pk)
    }
    const keys = new Map<string, ReadonlySet<string>>([[row.table, held]])
    for (const [i, t] of others.entries()) {
      const out = looked[i]!
      if (out.kind === 'refused') return { kind: 'refused', reason: `${out.reason}:${t.table}` }
      if (out.rows.length > 1) return { kind: 'refused', reason: `key_not_unique:${t.table}` }
      const pk = out.rows[0]?.[0]
      if (out.rows.length === 1 && pk !== row.pk)
        return { kind: 'refused', reason: `key_mismatch:${t.table}` }
      keys.set(t.table, new Set(out.rows.length === 1 ? [row.pk] : []))
    }
    return { kind: 'complete', keys }
  } catch (err) {
    if (signal.aborted) return { kind: 'truncated', cause: 'read_aborted' }
    return { kind: 'refused', reason: `read_failed: ${errText(err)}` }
  }
}

/** One lab database a span reads: its index in the run's resolved databases and its introspected catalog. */
export interface CreatePlant {
  readonly plantIndex: number
  readonly plant: DbPlant
  readonly graph: DbSchemaGraph
}

/** One database's pre read (its owner plane and its keys, read concurrently), or its own failure. Never throws. */
async function readPrePlant(
  p: CreatePlant,
  ownershipContext: DbSnapshotOwnershipContext,
  signal: AbortSignal,
): Promise<{ readonly kind: 'complete'; readonly read: PrePlantRead } | DbKeyScanFailure> {
  try {
    const [resolution, scan] = await Promise.all([
      resolveLiveRowOwnership(p.plant, ownershipContext.personas, signal, p.graph),
      scanSinglePkKeys(p.plant, p.graph, signal),
    ])
    if (scan.kind !== 'complete') return scan
    const { ownershipDigest, partyIdentityRows, unresolvedParties } = resolution
    return {
      kind: 'complete',
      read: { ownershipDigest, partyIdentityRows, unresolvedParties, keys: scan.keys },
    }
  } catch (err) {
    if (signal.aborted) return { kind: 'truncated', cause: 'read_aborted' }
    return { kind: 'refused', reason: `ownership_unresolved: ${errText(err)}` }
  }
}

/** The pre-create read of `canary` over `plants`, every lab database holding a table (see {@link DbCreatePreRead}). */
export async function captureCreatePreSnapshot(
  plants: readonly CreatePlant[],
  canary: DbCanary,
  ownershipContext: DbSnapshotOwnershipContext,
  signal: AbortSignal,
): Promise<DbCreatePreRead> {
  try {
    const [[where], reads] = await Promise.all([
      locateDbCanaries(
        plants.map(p => p.plant),
        [canary],
        ownershipContext,
        signal,
        'one',
        plants.map(p => p.graph),
      ),
      Promise.all(plants.map(p => readPrePlant(p, ownershipContext, signal))),
    ])
    if (where?.kind !== 'refused' || where.reason !== 'row_absent')
      return {
        kind: 'refused',
        reason: `canary_not_absent:${where?.kind === 'row' ? 'row' : (where?.reason ?? 'none')}`,
      }
    const byPlant = new Map<number, PrePlantRead>()
    const dropped: DbKeyScanFailure[] = []
    for (const [i, r] of reads.entries()) {
      if (r.kind === 'complete') byPlant.set(plants[i]!.plantIndex, r.read)
      else dropped.push(r)
    }
    const [failure] = dropped
    if (byPlant.size === 0) return failure ?? { kind: 'refused', reason: 'lab_db_tables_unmatched' }
    return { kind: 'complete', byPlant, dropped }
  } catch (err) {
    if (signal.aborted) return { kind: 'truncated', cause: 'read_aborted' }
    return { kind: 'refused', reason: `locate_failed: ${errText(err)}` }
  }
}

/** The post-create read of `canary` over the pre read's `plants` (see {@link DbCreatePostRead}). */
export async function captureCreatePostSnapshot(
  plants: readonly CreatePlant[],
  canary: DbCreatePostCanary,
  ownershipContext: DbSnapshotOwnershipContext,
  signal: AbortSignal,
): Promise<DbCreatePostRead> {
  try {
    const [location] = await locateDbCanariesOnPlants(
      plants.map(p => p.plant),
      [canary],
      ownershipContext,
      signal,
      'any_in_one_row',
      { kind: 'created_wire_key', keys: new Set(canary.createdWireKeys) },
      plants.map(p => p.graph),
    )
    if (location === undefined) return { kind: 'truncated', cause: 'count_mismatch' }
    if (location.kind !== 'row') return { kind: 'unlocated', location }
    const { plantIndex, plant, graph } = plants[location.plantIndex]!
    const scan = await scanCreatedRowKeys(plant, graph, location, signal)
    return scan.kind === 'complete'
      ? { kind: 'complete', plantIndex, location, keys: scan.keys }
      : scan
  } catch (err) {
    if (signal.aborted) return { kind: 'truncated', cause: 'read_aborted' }
    return { kind: 'refused', reason: `locate_failed: ${errText(err)}` }
  }
}
