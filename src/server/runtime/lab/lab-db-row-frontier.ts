/**
 * DJ-DB-OWNERSHIP-PLANE S2: the grant frontier of one keyed lab DB row (`layer: runtime`, extracted from
 * `lab-db-row-ownership.ts`, the live ownership engine it classifies against).
 *   - `classifyRowWithFrontier`: one keyed row's live owner custody (`liveCustodyOf`, with its `LiveOwnershipProof`
 *     lineage) plus its grant frontier (`links`): every row whose declared FK points at the row or at one of its FK
 *     ancestors, the ancestors themselves and the party identity rows, bounded by `DB_ROW_SNAPSHOT_MAX_ROWS` (a breach
 *     is `truncated`, fail closed);
 *   - `classifyFrontierSiblings`: present same-table frontier siblings re-classified by the same live custody walk.
 * The frontier reads one inbound hop around the row and its ancestors (a 2-hop share through another container is not
 * observed here: the kernel's own share checks stay the guard). Never reads a table or column name.
 */
import {
  DB_ROW_SNAPSHOT_MAX_ROWS,
} from '../../core/budgets/run-safety-budgets-lab.ts'
import type { DbRowObservation, RowOwnerCustody } from '../../host-db-snapshot-log.ts'
import type { DbPlant, DbRowRef, DbRowSelect, DbSchemaGraph } from './db-plant.ts'
import { singlePkOf } from './db-plant-reads.ts'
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

/** The ceiling breach of a frontier read (`DB_ROW_SNAPSHOT_MAX_ROWS` / `_CELLS_PER_ROW`): the caller fails closed. */
export class FrontierCeilingError extends Error {
  readonly ceiling: 'row_ceiling' | 'cell_ceiling'
  constructor(ceiling: 'row_ceiling' | 'cell_ceiling') {
    super(`db row frontier ${ceiling}`)
    this.ceiling = ceiling
  }
}

/** A row key of a table with no single-column primary key: its whole cell tuple (column-sorted), never a guess. */
const tupleKey = (columns: readonly string[], values: readonly (string | null)[]): string =>
  JSON.stringify(columns.map((c, i) => [c, values[i] ?? null]))

/** A row's live custody and grant frontier, or a ceiling breach (fail closed). */
export type FrontierClassification =
  | {
      readonly kind: 'classified'
      /** The row's live custody (`owned`: with its `LiveOwnershipProof` lineage). */
      readonly custody: LiveCustody
      readonly links: readonly DbRowObservation[]
    }
  | { readonly kind: 'truncated'; readonly cause: 'row_ceiling' | 'cell_ceiling' }

export interface FrontierRow {
  readonly key: string
  readonly row: DbRowObservation
}

/**
 * The grant frontier of the row `ref` with `cells` (module doc): its FK-ancestor closure (each read whole, cycle-safe)
 * and every row whose declared FK points at the row or one of those ancestors (one inbound hop). Frontier rows carry no
 * custody of their own (`owner_fk_unproven` `U6`): the kernel reads their cells, never a host verdict on them.
 */
async function frontierOf(
  plant: DbPlant,
  graph: DbSchemaGraph,
  ref: DbRowRef,
  columns: readonly string[],
  values: readonly (string | null)[],
  signal: AbortSignal,
): Promise<FrontierRow[]> {
  const unclassified: RowOwnerCustody = { kind: 'owner_fk_unproven', reason: 'U6' }
  const out = new Map<string, FrontierRow>()
  const visited = new Set([rowKey(ref)])
  const spaceLeft = () => {
    if (out.size > DB_ROW_SNAPSHOT_MAX_ROWS) throw new FrontierCeilingError('row_ceiling')
  }
  const whole = (table: string): readonly [string, ...string[]] => {
    const cols = wholeRowColumns(graph.tables.get(table)!)
    if (cols === null) throw new FrontierCeilingError('cell_ceiling')
    return cols
  }
  const parentsOf = (table: string, cols: readonly string[], vals: readonly (string | null)[]) =>
    fkEdgesOf(graph, graph.tables.get(table)!, new Map(cols.map((c, i) => [c, vals[i] ?? null])))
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
      keyColumn: singlePkOf(graph, r.table)!,
      key: r.pk,
      columns: whole(r.table),
    }))
    const rows = await selectWhole(plant, reqs, signal)
    level = []
    for (const [i, r] of fresh.entries()) {
      const found = rows[i]!
      if (found.length !== 1) continue
      const schema = graph.tables.get(r.table)!
      out.set(rowKey(r), {
        key: rowKey(r),
        row: observeRow(schema, r, reqs[i]!.columns, found[0]!, unclassified),
      })
      spaceLeft()
      chain.push(r)
      level.push(
        ...parentsOf(r.table, reqs[i]!.columns, found[0]!).map(e => ({
          table: e.parentTable,
          pk: e.parentPk,
        })),
      )
    }
  }
  // Inbound: every row referencing the row or an ancestor through a declared FK to its own key.
  const inbound: { readonly via: string; readonly req: DbRowSelect }[] = []
  for (const r of chain) {
    const pk = singlePkOf(graph, r.table)
    for (const [via, j] of graph.tables)
      for (const fk of j.foreignKeys.filter(f => f.refTable === r.table && f.refColumn === pk))
        inbound.push({
          via,
          req: { table: via, keyColumn: fk.column, key: r.pk, columns: whole(via) },
        })
  }
  const found = await selectWhole(
    plant,
    inbound.map(i => i.req),
    signal,
  )
  for (const [i, { via, req }] of inbound.entries()) {
    const schema = graph.tables.get(via)!
    const jPk = singlePkOf(graph, via)
    for (const vals of found[i]!) {
      const pk =
        jPk === null ? tupleKey(req.columns, vals) : (vals[req.columns.indexOf(jPk)] ?? null)
      if (pk === null) continue
      const key = rowKey({ table: via, pk })
      if (visited.has(key) || out.has(key)) continue
      out.set(key, {
        key,
        row: observeRow(schema, { table: via, pk }, req.columns, vals, unclassified),
      })
      spaceLeft()
    }
  }
  return [...out.values()]
}

/** Present same-table frontier siblings re-classified by the ONE live `liveCustodyOf` walk against `target.owner`. */
export async function classifyFrontierSiblings(
  plant: DbPlant,
  resolution: LiveOwnershipResolution,
  target: OwnedRowTarget,
  frontier: readonly FrontierRow[],
  signal: AbortSignal,
): Promise<readonly FrontierRow[]> {
  const out: FrontierRow[] = []
  for (const f of frontier) {
    if (f.row.table !== target.table || f.row.presence !== 'present') {
      out.push(f)
      continue
    }
    const cells = new Map(
      f.row.cells.map(c => [c.column, c.value.kind === 'text' ? c.value.spelling : null]),
    )
    const sibling = { ...target, pk: f.row.pk }
    const { owner } = await liveCustodyOf(plant, resolution, sibling, cells, signal)
    out.push({ key: f.key, row: { ...f.row, owner } })
  }
  return out
}

/**
 * One keyed row's live custody and grant frontier (module doc). The row is read whole by its single-column primary
 * key; a row the read does not find exactly once is `owner_fk_unproven` with no frontier. Throws on a read failure.
 */
export async function classifyRowWithFrontier(
  plant: DbPlant,
  target: OwnedRowTarget,
  resolution: LiveOwnershipResolution,
  signal: AbortSignal,
): Promise<FrontierClassification> {
  const graph = resolution.graph
  const t = graph.tables.get(target.table)
  const keyColumn = singlePkOf(graph, target.table)
  if (t === undefined || keyColumn === null)
    throw new Error(`row ownership: ${target.table} has no single-column primary key`)
  const columns = wholeRowColumns(t)
  if (columns === null) return { kind: 'truncated', cause: 'cell_ceiling' }
  const [rows] = await selectWhole(
    plant,
    [{ table: target.table, keyColumn, key: target.pk, columns }],
    signal,
  )
  if (rows!.length !== 1)
    return {
      kind: 'classified',
      custody: { kind: 'unowned', owner: { kind: 'owner_fk_unproven', reason: 'U6' } },
      links: [],
    }
  const values = rows![0]!
  const cells = new Map(columns.map((c, i) => [c, values[i] ?? null] as const))
  try {
    const custody = await liveCustodyOf(plant, resolution, target, cells, signal)
    const ref = { table: target.table, pk: target.pk }
    const read = await frontierOf(plant, graph, ref, columns, values, signal)
    const frontier =
      custody.kind === 'owned' && target.owner !== null
        ? await classifyFrontierSiblings(plant, resolution, target, read, signal)
        : read
    const links = new Map(frontier.map(f => [f.key, f.row] as const))
    // A party identity row keeps its party custody even when it is also an FK ancestor of the row.
    for (const r of resolution.partyIdentityRows)
      if (rowKey(r) !== rowKey(ref)) links.set(rowKey(r), r)
    if (links.size > DB_ROW_SNAPSHOT_MAX_ROWS) return { kind: 'truncated', cause: 'row_ceiling' }
    return { kind: 'classified', custody, links: [...links.values()] }
  } catch (err) {
    if (err instanceof FrontierCeilingError) return { kind: 'truncated', cause: err.ceiling }
    throw err
  }
}
