/**
 * DJ-DB-OWNERSHIP-PLANE S2: the grant frontier of one keyed lab DB row (`layer: runtime`, extracted from
 * `lab-db-row-ownership.ts`, the live ownership engine it classifies against).
 *   - `classifyRowWithFrontier`: one keyed row's live owner custody (`liveCustodyOf`, with its `LiveOwnershipProof`
 *     lineage) plus its grant frontier (`links`): every row whose declared FK points at the row or at one of its FK
 *     ancestors, the ancestors themselves and the party identity rows, however many (every row of an owner hangs off the
 *     owner's identity row, so a row count says nothing about the target);
 *   - `classifyFrontierSiblings`: present same-table frontier siblings re-classified by the same live custody walk.
 * The frontier reads one inbound hop around the row and its ancestors (a 2-hop share through another container is not
 * observed here: the kernel's own share checks stay the guard). Never reads a table or column name.
 *   - `classifyDepartedFrontier`: the same frontier around a row a read found gone, walked from the cells an earlier
 *     read of the bracket saw it with; every frontier row is still read live, so a parent deleted with it stays out.
 * AUDIT20 PR3: a composite-primary-key row is keyed by its `compositeRowPk` (`keyedRowSelect`), and every declared FK
 * into or out of a walked row the walk cannot follow (`fk_unwalkable`) is named in the classification's `omitted`
 * tables, never silently skipped: the kernel fails closed on an absence claim over a table the read did not cover.
 */
import { compositePkComponents, compositeRowPk } from '../../core/ids/custody-ids.ts'
import type {
  DbOmittedTable,
  DbRowObservation,
  RowOwnerCustody,
} from '../../host-db-snapshot-log.ts'
import type { DbPlant, DbRowKey, DbRowRef, DbRowSelect, DbSchemaGraph } from './db-plant.ts'
import { mapNonEmpty } from './db-engine/stream.ts'
import { fkHeld, singlePkOf, unwalkableFksOf, walkableFksOf } from './db-plant-reads.ts'
import {
  fkEdgesOf,
  liveCustodyOf,
  observeRow,
  selectWhole,
  wholeRowColumns,
  type LiveCustody,
  type LiveOwnershipResolution,
  type OwnedRowTarget,
} from './lab-db-row-ownership.ts'
import { rowKey } from './lab-db-seed-adoption-fk-walk.ts'

/** A row key of a table with no primary key at all: its whole cell tuple (column-sorted), never a guess. */
const tupleKey = (columns: readonly string[], values: readonly (string | null)[]): string =>
  JSON.stringify(columns.map((c, i) => [c, values[i] ?? null]))

/**
 * One read row's key: its single primary-key cell, its `compositeRowPk` over the catalog's declared key columns (any
 * null key cell: `null`, unkeyed), or for a table declaring no primary key its whole cell tuple.
 */
export function readRowKey(
  graph: DbSchemaGraph,
  table: string,
  columns: readonly string[],
  values: readonly (string | null)[],
): string | null {
  const primaryKey = graph.tables.get(table)?.primaryKey ?? []
  if (primaryKey.length === 0) return tupleKey(columns, values)
  const cells = primaryKey.map(c => {
    const at = columns.indexOf(c)
    return at < 0 ? null : (values[at] ?? null)
  })
  if (cells.some(v => v === null)) return null
  if (primaryKey.length === 1) return cells[0]!
  return compositeRowPk(primaryKey.map((c, i) => [c, cells[i]!] as const))
}

/**
 * How the host reads one keyed row (AUDIT20 PR3): an equality read on every primary-key column at once.
 * `no_primary_key`: the catalog declares none; `pk_shape_mismatch`: a composite key whose columns are not the
 * catalog's declared key columns in order, or a single-column key spelled as a composite.
 */
export type KeyedRowSelect =
  | {
      readonly kind: 'select'
      readonly key: DbRowKey
    }
  | {
      readonly kind: 'refused'
      readonly reason: 'table_unknown' | 'no_primary_key' | 'pk_shape_mismatch'
    }

export function keyedRowSelect(graph: DbSchemaGraph, table: string, pk: string): KeyedRowSelect {
  const t = graph.tables.get(table)
  if (t === undefined) return { kind: 'refused', reason: 'table_unknown' }
  const [first, ...rest] = t.primaryKey
  if (first === undefined) return { kind: 'refused', reason: 'no_primary_key' }
  const components = compositePkComponents(pk)
  if (rest.length === 0)
    return components === null
      ? { kind: 'select', key: [[first, pk]] }
      : { kind: 'refused', reason: 'pk_shape_mismatch' }
  const declared = (c: readonly (readonly [string, string])[]): boolean =>
    c.length === t.primaryKey.length && c.every(([column], i) => column === t.primaryKey[i])
  if (components === null || !declared(components))
    return { kind: 'refused', reason: 'pk_shape_mismatch' }
  const key = mapNonEmpty([first, ...rest], (column, i) => [column, components[i]![1]] as const)
  return { kind: 'select', key }
}

/**
 * The declared FKs into or out of `table`, single or composite, the walk cannot follow (`fk_unwalkable`; `cells`: the
 * row's own read, an outbound FK with a NULL component references nothing).
 */
function unwalkableOf(
  graph: DbSchemaGraph,
  table: string,
  cells: ReadonlyMap<string, string | null>,
): DbOmittedTable[] {
  const out: DbOmittedTable[] = []
  const own = graph.tables.get(table)
  for (const fk of own === undefined ? [] : unwalkableFksOf(graph, own))
    if (fkHeld(fk, c => cells.get(c) ?? null))
      out.push({ table: fk.refTable, reason: 'fk_unwalkable' })
  for (const via of own?.unreadableReferrers ?? [])
    out.push({ table: via, reason: 'fk_unwalkable' })
  for (const [via, j] of graph.tables)
    if (unwalkableFksOf(graph, j).some(fk => fk.refTable === table))
      out.push({ table: via, reason: 'fk_unwalkable' })
  return out
}

/** Omitted tables deduplicated and sorted by `(table, reason)` (one canonical list per capture). */
export function canonicalOmitted(omitted: readonly DbOmittedTable[]): DbOmittedTable[] {
  const byKey = new Map(omitted.map(o => [JSON.stringify([o.table, o.reason]), o] as const))
  return [...byKey]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([, o]) => ({ table: o.table, reason: o.reason }))
}

/** A row's live custody and grant frontier. */
export interface FrontierClassification {
  readonly kind: 'classified'
  /** The row's live custody (`owned`: with its `LiveOwnershipProof` lineage). */
  readonly custody: LiveCustody
  readonly links: readonly DbRowObservation[]
  /** The tables a declared FK of the row or its ancestors reaches that the walk could not follow. */
  readonly omitted: readonly DbOmittedTable[]
}

/**
 * One keyed row's frontier read: classified, or no single row to classify. Neither other arm is an ownership verdict:
 * `absent` (the read matched no row) and `ambiguous` (the key matched several) never read as an unproven owner.
 */
export type RowFrontierRead =
  | FrontierClassification
  | { readonly kind: 'absent' }
  | { readonly kind: 'ambiguous'; readonly cause: 'multiple_rows' }

export interface FrontierRow {
  readonly key: string
  readonly row: DbRowObservation
}

/**
 * The grant frontier of the row `ref` with `cells` (module doc): its FK-ancestor closure (each read whole, cycle-safe)
 * and every row whose declared FK points at the row or one of those ancestors (one inbound hop). Frontier rows carry no
 * custody of their own (`owner_fk_unproven` `U6`): the kernel reads their cells, never a host verdict on them. `omitted`
 * gains every table a declared FK of the walked rows reaches that the walk cannot follow (`unwalkableOf`).
 */
async function frontierOf(
  plant: DbPlant,
  graph: DbSchemaGraph,
  ref: DbRowRef,
  columns: readonly string[],
  values: readonly (string | null)[],
  signal: AbortSignal,
  omitted: DbOmittedTable[],
): Promise<FrontierRow[]> {
  const unclassified: RowOwnerCustody = { kind: 'owner_fk_unproven', reason: 'U6' }
  const out = new Map<string, FrontierRow>()
  const visited = new Set([rowKey(ref)])
  const whole = (table: string) => wholeRowColumns(graph.tables.get(table)!)
  const parentsOf = (table: string, cols: readonly string[], vals: readonly (string | null)[]) => {
    const cells = new Map(cols.map((c, i) => [c, vals[i] ?? null] as const))
    omitted.push(...unwalkableOf(graph, table, cells))
    return fkEdgesOf(graph, graph.tables.get(table)!, cells)
  }
  // Ancestors: one batched read per depth.
  const chain: DbRowRef[] = [ref]
  let level = parentsOf(ref.table, columns, values).map(e => ({
    table: e.parentTable,
    pk: e.parentPk,
  }))
  while (level.length > 0) {
    const fresh = [...new Map(level.map(r => [rowKey(r), r] as const)).values()].filter(
      r => !visited.has(rowKey(r)),
    )
    for (const r of fresh) visited.add(rowKey(r))
    const reqs = fresh.map(r => ({
      table: r.table,
      key: [[singlePkOf(graph, r.table)!, r.pk]] as const,
      columns: whole(r.table),
    }))
    const rows = await selectWhole(plant, reqs, signal)
    level = []
    for (const [i, r] of fresh.entries()) {
      const found = rows[i]!
      if (found.length > 1) throw new Error(`row ownership: ${r.table} primary key is not unique`)
      if (found.length === 0) continue // a dangling FK names no ancestor
      const schema = graph.tables.get(r.table)!
      out.set(rowKey(r), {
        key: rowKey(r),
        row: observeRow(schema, r, reqs[i]!.columns, found[0]!, unclassified),
      })
      chain.push(r)
      level.push(
        ...parentsOf(r.table, reqs[i]!.columns, found[0]!).map(e => ({
          table: e.parentTable,
          pk: e.parentPk,
        })),
      )
    }
  }
  // Inbound: every row referencing the row or an ancestor through a declared FK to its own key. A composite FK is read
  // by its key component alone: a row with a NULL component is share evidence the kernel judges, never dropped here.
  const inbound: { readonly via: string; readonly req: DbRowSelect }[] = []
  for (const r of chain) {
    for (const [via, j] of graph.tables)
      for (const fk of walkableFksOf(graph, j).filter(f => f.refTable === r.table))
        inbound.push({
          via,
          req: { table: via, key: [[fk.key.column, r.pk]], columns: whole(via) },
        })
  }
  const found = await selectWhole(
    plant,
    inbound.map(i => i.req),
    signal,
  )
  for (const [i, { via, req }] of inbound.entries()) {
    const schema = graph.tables.get(via)!
    for (const vals of found[i]!) {
      const pk = readRowKey(graph, via, req.columns, vals)
      if (pk === null) {
        // A referencing row with a NULL key cell cannot be named as a link: its table is uncovered, never clean.
        omitted.push({ table: via, reason: 'fk_unwalkable' })
        continue
      }
      const key = rowKey({ table: via, pk })
      if (visited.has(key) || out.has(key)) continue
      out.set(key, {
        key,
        row: observeRow(schema, { table: via, pk }, req.columns, vals, unclassified),
      })
    }
  }
  return [...out.values()]
}

/** A keyed row to read, with the row as the latest earlier read of its bracket that found it present saw it. */
export interface ObservedRowTarget extends OwnedRowTarget {
  readonly lastPresent: DbRowObservation
}

/** One read row's cells by column (SQL `NULL`: `null`). */
const cellsOf = (row: DbRowObservation): Map<string, string | null> =>
  new Map(row.cells.map(c => [c.column, c.value.kind === 'text' ? c.value.spelling : null]))

/** The live custody walk a sibling is classified by: `liveCustodyOf`, or one capture's memo of it. */
export type CustodyWalk = typeof liveCustodyOf

/**
 * `liveCustodyOf` walked once per `(row, claimed owner)`, for the ONE capture (one plant view, one resolution) that
 * holds it: hundreds of targets of one owner share the same frontier siblings.
 */
export function capturedCustodyWalk(): CustodyWalk {
  const walked = new Map<string, Promise<LiveCustody>>()
  return (plant, res, target, cells, signal) => {
    const key = JSON.stringify([target.table, target.pk, target.owner])
    const known = walked.get(key)
    if (known !== undefined) return known
    const walk = liveCustodyOf(plant, res, target, cells, signal)
    walked.set(key, walk)
    return walk
  }
}

/** Present same-table frontier siblings re-classified by the ONE live `liveCustodyOf` walk against `target.owner`. */
export async function classifyFrontierSiblings(
  plant: DbPlant,
  resolution: LiveOwnershipResolution,
  target: OwnedRowTarget,
  frontier: readonly FrontierRow[],
  signal: AbortSignal,
  custodyOf: CustodyWalk = liveCustodyOf,
): Promise<readonly FrontierRow[]> {
  // Every sibling walks at once, so a coalescing plant reads one ancestor level of all of them together.
  const classify = async (f: FrontierRow): Promise<FrontierRow> => {
    if (f.row.table !== target.table || f.row.presence !== 'present') return f
    const cells = cellsOf(f.row)
    const sibling = { ...target, pk: f.row.pk }
    const { owner } = await custodyOf(plant, resolution, sibling, cells, signal)
    return { key: f.key, row: { ...f.row, owner } }
  }
  return Promise.all(frontier.map(classify))
}

/**
 * One keyed row's live custody and grant frontier (module doc). The row is read whole by its primary key
 * (`keyedRowSelect`: single-column or composite); a row the read does not find exactly once is `absent` / `ambiguous`.
 * Throws on a read failure or an unkeyable target.
 */
export async function classifyRowWithFrontier(
  plant: DbPlant,
  target: OwnedRowTarget,
  resolution: LiveOwnershipResolution,
  signal: AbortSignal,
  custodyOf: CustodyWalk = liveCustodyOf,
): Promise<RowFrontierRead> {
  const graph = resolution.graph
  const t = graph.tables.get(target.table)
  const keyed = keyedRowSelect(graph, target.table, target.pk)
  if (t === undefined || keyed.kind === 'refused')
    throw new Error(`row ownership: ${target.table} row key unreadable`)
  const columns = wholeRowColumns(t)
  const [rows] = await selectWhole(
    plant,
    [{ table: target.table, key: keyed.key, columns }],
    signal,
  )
  const [values, ...copies] = rows!
  if (values === undefined) return { kind: 'absent' }
  if (copies.length > 0) return { kind: 'ambiguous', cause: 'multiple_rows' }
  const cells = new Map(columns.map((c, i) => [c, values[i] ?? null] as const))
  return classifyCells(plant, target, cells, resolution, signal, custodyOf)
}

/**
 * The live grant frontier of a row the read found gone, walked from its `lastPresent` cells (module doc). The custody
 * it carries only decides how same-table siblings are classified: a gone row is never reported as owned.
 */
export function classifyDepartedFrontier(
  plant: DbPlant,
  target: ObservedRowTarget,
  resolution: LiveOwnershipResolution,
  signal: AbortSignal,
  custodyOf: CustodyWalk,
): Promise<FrontierClassification> {
  return classifyCells(plant, target, cellsOf(target.lastPresent), resolution, signal, custodyOf)
}

/** The live custody and grant frontier of the row `target` with `cells`. */
async function classifyCells(
  plant: DbPlant,
  target: OwnedRowTarget,
  cells: ReadonlyMap<string, string | null>,
  resolution: LiveOwnershipResolution,
  signal: AbortSignal,
  custodyOf: CustodyWalk,
): Promise<FrontierClassification> {
  const graph = resolution.graph
  const [columns, values] = [[...cells.keys()], [...cells.values()]]
  const custody = await custodyOf(plant, resolution, target, cells, signal)
  const ref = { table: target.table, pk: target.pk }
  const omitted: DbOmittedTable[] = []
  const ancestry = await frontierOf(plant, graph, ref, columns, values, signal, omitted)
  const frontier =
    custody.kind === 'owned' && target.owner !== null
      ? await classifyFrontierSiblings(plant, resolution, target, ancestry, signal, custodyOf)
      : ancestry
  const links = new Map(frontier.map(f => [f.key, f.row] as const))
  // A party identity row keeps its party custody even when it is also an FK ancestor of the row.
  for (const r of resolution.partyIdentityRows)
    if (rowKey(r) !== rowKey(ref)) links.set(rowKey(r), r)
  return {
    kind: 'classified',
    custody,
    links: [...links.values()],
    omitted: canonicalOmitted(omitted),
  }
}
