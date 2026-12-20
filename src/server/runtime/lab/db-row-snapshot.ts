/**
 * DJ-DBDIFF S2: the host's keyed DB row snapshot reader (`layer: runtime`), the one producer of the row captures the
 * prove host signs into `HostDbRowSnapshotFact`s around a write probe (`prove-db-row-bracket.ts`).
 *
 * One capture reads every target row by its catalog primary key through `DbPlant.selectRows` (all catalog columns,
 * each typed by the engine catalog's `DbValueClass`, never by a column name), sorted by `(table, pk)` and column. A
 * keyed row the read finds no match for is `absent` (a deleted row); a key matching several rows is refused. Each
 * present row's owner custody is the live catalog FK walk (`walkOwnership`) from the row's own FK cells to the owner
 * principal's host-sealed anchors (`DbSnapshotOwnershipContext`): `owned`, `owner_fk_foreign`, `owner_fk_unproven`,
 * or `no_owner_fk` when the catalog declares no FK into or out of the row's table (a shared / public row).
 * The registered ceilings (`DB_ROW_SNAPSHOT_MAX_ROWS`, `DB_ROW_SNAPSHOT_MAX_CELLS_PER_ROW`) and every read / walk
 * error fail closed to a row-free `truncated` / `refused` capture; a partial read is never `complete`.
 */
import { createHash } from 'node:crypto'
import {
  DB_ROW_SNAPSHOT_MAX_CELLS_PER_ROW,
  DB_ROW_SNAPSHOT_MAX_ROWS,
} from '../../core/budgets/run-safety-budgets-lab.ts'
import type {
  DbCellObservation,
  DbRowObservation,
  DbSnapshotCapture,
  RowOwnerCustody,
} from '../../host-db-snapshot-log.ts'
import type { DbPlant, DbSchemaGraph, DbTableSchema } from './db-plant.ts'
import { singlePkOf } from './db-plant-reads.ts'
import {
  walkOwnership,
  type OwnershipAnchors,
  type OwnershipWalkInput,
} from './lab-db-seed-adoption-fk-walk.ts'

/** One keyed row the host snapshots, with the host persona its sealed custody names as owner (`null`: none / several). */
export interface DbRowTarget {
  readonly table: string
  readonly pk: string
  readonly owner: { readonly principal: string; readonly tenant: string } | null
}

/** The host-sealed ownership anchors (`OwnershipAnchors` row keys) of each owner principal a target names. */
export interface DbSnapshotOwnershipContext {
  readonly anchorsOf: ReadonlyMap<string, OwnershipAnchors>
}

/**
 * A capture's rows as read (`complete`: every keyed row, sorted), or why none ride. The prove host (verify layer) seals
 * a `complete` read into the kernel's `DbSnapshotCapture` (row count + digest) and signs it.
 */
export type DbRowRead =
  | { readonly kind: 'complete'; readonly rows: readonly DbRowObservation[] }
  | Exclude<DbSnapshotCapture, { readonly kind: 'complete' }>

/** One capture: the catalog digest and table scope it was read under, and its read. */
export interface DbSnapshotReadOutcome {
  readonly catalogDigest: string
  readonly tables: readonly string[]
  readonly capture: DbRowRead
}

/**
 * The run's lab DB row snapshot reader as the prove host consumes it (`ProveDbSnapshotPort`). `bound`: `capture`
 * never throws (a failed read is a `refused` / `truncated` read). `unavailable`: no lab DB is reachable.
 */
export type DbSnapshotPort =
  | {
      readonly kind: 'bound'
      readonly capture: (
        targets: readonly DbRowTarget[],
        ownership: DbSnapshotOwnershipContext,
        signal: AbortSignal,
      ) => Promise<DbSnapshotReadOutcome>
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')
const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** SHA-256 of the catalog slice of `tables`: each column's declared type and value class, the primary key, the FKs. */
function catalogDigestOf(graph: DbSchemaGraph, tables: readonly string[]): string {
  const slice = tables.map(table => {
    const t = graph.tables.get(table)
    if (t === undefined) return [table, null]
    const columns = [...t.columns]
      .sort(([a], [b]) => byText(a, b))
      .map(([name, c]) => [name, c.declaredType, c.valueClass])
    const fks = t.foreignKeys.map(f => [f.column, f.refTable, f.refColumn])
    return [table, graph.engine, columns, t.primaryKey, fks]
  })
  return sha256(JSON.stringify(slice))
}

/** The catalog declares no FK out of `table` and none into it: no owner FK can exist (a shared / public row). */
function hasNoOwnerFk(graph: DbSchemaGraph, table: string, t: DbTableSchema): boolean {
  if (t.foreignKeys.length > 0 || t.compositeForeignKeys > 0) return false
  return ![...graph.tables.values()].some(o => o.foreignKeys.some(f => f.refTable === table))
}

interface Located {
  readonly target: DbRowTarget
  readonly columns: readonly [string, ...string[]]
  readonly values: readonly (string | null)[] | null
}

type Read =
  | { readonly kind: 'located'; readonly rows: readonly Located[] }
  | { readonly kind: 'failed'; readonly capture: DbRowRead }

const refused = (reason: string): Read => ({ kind: 'failed', capture: { kind: 'refused', reason } })
const truncated = (cause: Extract<DbSnapshotCapture, { kind: 'truncated' }>['cause']): Read => ({
  kind: 'failed',
  capture: { kind: 'truncated', cause },
})

/** Every keyed target row read whole (or the first refusal / ceiling breach). */
async function readTargets(
  plant: DbPlant,
  graph: DbSchemaGraph,
  targets: readonly DbRowTarget[],
  signal: AbortSignal,
): Promise<Read> {
  const specs: { target: DbRowTarget; keyColumn: string; columns: [string, ...string[]] }[] = []
  for (const target of targets) {
    const t = graph.tables.get(target.table)
    const keyColumn = singlePkOf(graph, target.table)
    if (t === undefined) return refused(`table_unknown:${target.table}`)
    if (keyColumn === null) return refused(`no_single_primary_key:${target.table}`)
    const [first, ...rest] = [...t.columns.keys()].sort(byText)
    if (first === undefined) return refused(`no_columns:${target.table}`)
    if (rest.length + 1 > DB_ROW_SNAPSHOT_MAX_CELLS_PER_ROW) return truncated('cell_ceiling')
    specs.push({ target, keyColumn, columns: [first, ...rest] })
  }
  const reqs = specs.map(s => ({
    table: s.target.table,
    keyColumn: s.keyColumn,
    key: s.target.pk,
    columns: s.columns,
  }))
  const outcomes = await plant.selectRows(reqs, signal)
  if (outcomes.length !== specs.length) return truncated('count_mismatch')
  const located: Located[] = []
  for (const [i, s] of specs.entries()) {
    const out = outcomes[i]!
    if (out.kind === 'refused') return refused(`${out.reason}:${s.target.table}`)
    if (out.rows.length > 1) return refused(`key_not_unique:${s.target.table}`)
    const values = out.rows[0] ?? null
    if (values !== null && values.length !== s.columns.length) return truncated('count_mismatch')
    located.push({ target: s.target, columns: s.columns, values })
  }
  return { kind: 'located', rows: located }
}

/** The live owner custody of each present located row (`null` for an absent one), walked in one batch. */
async function custodyOf(
  plant: DbPlant,
  graph: DbSchemaGraph,
  located: readonly Located[],
  ownership: DbSnapshotOwnershipContext,
  signal: AbortSignal,
): Promise<readonly (RowOwnerCustody | null)[]> {
  const custody: (RowOwnerCustody | null)[] = located.map(() => null)
  const walks: { at: number; input: OwnershipWalkInput }[] = []
  for (const [at, l] of located.entries()) {
    if (l.values === null) continue
    const t = graph.tables.get(l.target.table)!
    if (hasNoOwnerFk(graph, l.target.table, t)) {
      custody[at] = { kind: 'no_owner_fk' }
      continue
    }
    const anchors =
      l.target.owner === null ? undefined : ownership.anchorsOf.get(l.target.owner.principal)
    if (anchors === undefined) {
      custody[at] = { kind: 'owner_fk_unproven', reason: 'U6' }
      continue
    }
    const fkColumns = new Set(t.foreignKeys.map(f => f.column))
    const cells = new Map(
      l.columns.flatMap((c, i) => (fkColumns.has(c) ? [[c, l.values![i] ?? null] as const] : [])),
    )
    const row = { table: l.target.table, pk: l.target.pk }
    walks.push({ at, input: { row, start: { kind: 'marker_row', cells }, anchors } })
  }
  const outcomes = await walkOwnership(
    plant,
    graph,
    walks.map(w => w.input),
    signal,
  )
  for (const [i, { at }] of walks.entries()) {
    const out = outcomes[i]!
    const owner = located[at]!.target.owner!
    custody[at] =
      out.kind === 'owned'
        ? { kind: 'owned', principal: owner.principal, tenant: owner.tenant }
        : out.kind === 'owner_fk_foreign'
          ? { kind: 'owner_fk_foreign' }
          : { kind: 'owner_fk_unproven', reason: out.unprovenReason }
  }
  return custody
}

/** The sorted, catalog-typed row observations of the located targets. */
function observationsOf(
  graph: DbSchemaGraph,
  located: readonly Located[],
  custody: readonly (RowOwnerCustody | null)[],
): DbRowObservation[] {
  const rows = located.map((l, at): DbRowObservation => {
    const base = { table: l.target.table, pk: l.target.pk }
    if (l.values === null)
      return { ...base, presence: 'absent', owner: { kind: 'no_owner_fk' }, cells: [] }
    const schema = graph.tables.get(l.target.table)!
    const cells = l.columns.map((column, i): DbCellObservation => {
      const v = l.values![i] ?? null
      return {
        column,
        valueClass: schema.columns.get(column)!.valueClass,
        value: v === null ? { kind: 'null' } : { kind: 'text', spelling: v },
      }
    })
    return { ...base, presence: 'present', owner: custody[at]!, cells }
  })
  return rows.sort((a, b) => byText(a.table, b.table) || byText(a.pk, b.pk))
}

/** Distinct targets in `(table, pk)` order: one read per key (a repeated key never reads twice). */
function distinctTargets(targets: readonly DbRowTarget[]): DbRowTarget[] {
  const byKey = new Map<string, DbRowTarget>()
  for (const t of targets) byKey.set(JSON.stringify([t.table, t.pk]), t)
  return [...byKey.values()].sort((a, b) => byText(a.table, b.table) || byText(a.pk, b.pk))
}

/**
 * Capture one keyed snapshot of `targets` (module doc). Never throws for a read or walk error (a `refused` capture
 * naming it); an aborted read is `truncated` (`read_aborted`).
 */
export async function captureDbRowSnapshot(
  plant: DbPlant,
  targets: readonly DbRowTarget[],
  ownershipContext: DbSnapshotOwnershipContext,
  signal: AbortSignal,
): Promise<DbSnapshotReadOutcome> {
  const keyed = distinctTargets(targets)
  const tables = [...new Set(keyed.map(t => t.table))].sort(byText)
  const outcome = (catalogDigest: string, capture: DbRowRead): DbSnapshotReadOutcome => ({
    catalogDigest,
    tables,
    capture,
  })
  if (keyed.length > DB_ROW_SNAPSHOT_MAX_ROWS)
    return outcome('', { kind: 'truncated', cause: 'row_ceiling' })
  let graph: DbSchemaGraph
  try {
    graph = await plant.introspect(signal)
  } catch (err) {
    if (signal.aborted) return outcome('', { kind: 'truncated', cause: 'read_aborted' })
    return outcome('', { kind: 'refused', reason: `introspect_failed: ${errText(err)}` })
  }
  const catalogDigest = catalogDigestOf(graph, tables)
  try {
    const read = await readTargets(plant, graph, keyed, signal)
    if (read.kind === 'failed') return outcome(catalogDigest, read.capture)
    const located = read.rows
    const custody = await custodyOf(plant, graph, located, ownershipContext, signal)
    return outcome(catalogDigest, {
      kind: 'complete',
      rows: observationsOf(graph, located, custody),
    })
  } catch (err) {
    if (signal.aborted) return outcome(catalogDigest, { kind: 'truncated', cause: 'read_aborted' })
    return outcome(catalogDigest, { kind: 'refused', reason: `read_failed: ${errText(err)}` })
  }
}
