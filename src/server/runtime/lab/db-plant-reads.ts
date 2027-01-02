/**
 * Batched catalog-row reads of the lab DB plant (`layer: runtime`, `db-plant.ts` sibling). Every read the plant issues
 * is a `SelectSpec` (rows of one table where any key column matches any of its keys); any number of specs ride as few
 * engine `exec`s as the engine's physical limits allow, each a single statement (`DbEngineSql.streamRows`) over a `UNION ALL` of
 * tagged branches (at most `DB_PLANT_READ_MAX_COMPOUND_TERMS` branches and `DB_PLANT_READ_SQL_MAX_BYTES` of SQL, the
 * one argv string the client receives), so a large schema costs a handful of container spawns instead of one per query. FK-closure walks advance level by level across every start
 * row at once (one batch per level) with the exact first-refusal order of a FIFO walk; the scope verdict over a walked
 * closure is pure. Identifiers are catalog names quoted per engine and every value is hex-encoded by the driver.
 */
import {
  DB_PLANT_READ_MAX_COMPOUND_TERMS,
  DB_PLANT_READ_SQL_MAX_BYTES,
} from '../../core/budgets/run-safety-budgets-lab.ts'
import { type DbEngineSql, DRIVERS } from './db-engine/driver.ts'
import type { SqlOperand } from './db-engine/sql-operand.ts'
import {
  DbPlantProtocolError,
  integerOf,
  mapNonEmpty,
  type NonEmpty,
  type StreamQuery,
  streamQuery,
  type StreamRecord,
} from './db-engine/stream.ts'
import type {
  DbFkColumn,
  DbForeignKey,
  DbGraphForeignKey,
  DbPlantRefusal,
  DbPlantScope,
  DbRowKey,
  DbRowRef,
  DbRowSelectOutcome,
  DbSchemaGraph,
  DbTableScan,
  DbTableSchema,
} from './db-plant.ts'

/**
 * Text values of `columns` on every row of `table` a match admits. Several keys ride ONE branch (one table scan), so a
 * many-value probe of a table costs one compound term.
 */
export type SelectSpec = { readonly table: string; readonly columns: readonly string[] } & (
  | {
      /** The cells of any one column list of `on` equal, binary-exact and component by component, any of `tuples`. */
      readonly match: 'exact'
      readonly on: NonEmpty<NonEmpty<string>>
      readonly tuples: NonEmpty<NonEmpty<string>>
    }
  | {
      /** The text form of any of `keyColumns` holds any of `keys` (binary). */
      readonly match: 'contains'
      readonly keyColumns: NonEmpty<string>
      readonly keys: NonEmpty<string>
    }
  | { readonly match: 'all' }
)

/** `columns` of the rows of `table` holding every cell of `key`. */
export const keyedSpec = (
  table: string,
  key: DbRowKey,
  columns: readonly string[],
): SelectSpec => ({
  table,
  columns,
  match: 'exact',
  on: [mapNonEmpty(key, ([column]) => column)],
  tuples: [mapNonEmpty(key, ([, value]) => value)],
})

export type SelectedRows = (string | null)[][]

/**
 * How a batch renders its selected cells: `text` (the form keys and readbacks carry), or `digest`, whose cells are only
 * ever hashed and tell every storage class apart (`DbEngineSql.digestCell`). Keys match on their text form in both.
 */
export type CellMode = 'text' | 'digest'

function cellRendererOf(d: DbEngineSql, mode: CellMode): (op: SqlOperand) => string {
  switch (mode) {
    case 'text':
      return d.asText
    case 'digest':
      return d.digestCell
    default:
      throw new DbPlantProtocolError(`unhandled cell mode ${JSON.stringify(mode satisfies never)}`)
  }
}

/** Runs any number of specs through `readSelectMany`; results align with `specs` (no exec for an empty batch). */
export type ReadMany = (
  specs: readonly SelectSpec[],
  signal: AbortSignal,
) => Promise<SelectedRows[]>

/** Runs ONE read statement inside the DB container and resolves its rows, each by the query's cell names. */
export type QueryRows = <K extends string>(
  query: StreamQuery<K>,
  what: string,
  signal: AbortSignal,
) => Promise<StreamRecord<K>[]>

/**
 * Every spec of a batch read in order through consecutive engine reads, each packed up to both physical ceilings
 * (SQLite's compound-SELECT term limit, the kernel's per-argv-string byte limit); results align with `specs`. The split
 * is lossless (each spec part rides exactly one read, `keyParts`), so no truncation telemetry applies; a one-key spec
 * whose select alone is over the byte ceiling cannot be split and fails fast before any exec.
 */
export async function readSelectMany(
  d: DbEngineSql,
  graph: DbSchemaGraph,
  specs: readonly SelectSpec[],
  query: QueryRows,
  signal: AbortSignal,
  cellMode: CellMode,
): Promise<SelectedRows[]> {
  const out: SelectedRows[] = specs.map(() => [])
  const { statements, cellKeys } = selectStatements(d, graph, specs, cellMode)
  // Read in statement order, so the rows of a split spec concatenate in order.
  for (const { query: q, parts } of statements) {
    const read = await query(q, 'select', signal)
    for (const [at, r] of parseTagged(read, parts, cellKeys, 'select').entries()) {
      const { spec, of } = parts[at]!
      // One by one: a table may have more rows than one call takes arguments.
      for (const row of fitRows(r, spec)) out[of]!.push(row)
    }
  }
  return out
}

/** One part of a spec that one statement reads; `of`: the spec's index. */
interface SelectPart {
  readonly table: string
  readonly spec: SelectSpec
  readonly of: number
}

/**
 * The statements that read `specs`, in order. Each row a statement answers begins with the place of its part in `parts`, and
 * has the cells of its spec's columns behind it, `NULL` up to the widest spec.
 */
export function selectStatements(
  d: DbEngineSql,
  graph: DbSchemaGraph,
  specs: readonly SelectSpec[],
  cellMode: CellMode,
): {
  readonly statements: readonly {
    readonly query: StreamQuery<string>
    readonly parts: readonly SelectPart[]
  }[]
  readonly cellKeys: readonly string[]
} {
  const cellSql = cellRendererOf(d, cellMode)
  const width = Math.max(1, ...specs.map(s => s.columns.length))
  const branch = (s: SelectSpec, q: number, cells: readonly string[]): string => {
    const values = cells.map((alias, i) => {
      const column = s.columns[i]
      const cell =
        column === undefined
          ? d.asText(d.nullOperand())
          : cellSql(columnSql(d, graph, s.table, column))
      return `${cell} AS ${alias}`
    })
    const where = whereOf(d, s, column => columnSql(d, graph, s.table, column))
    return `SELECT ${q} AS ${d.ident('q')}, ${values.join(', ')} FROM ${readFrom(d, graph, s.table)} WHERE ${where}`
  }
  const shape = selectShape(d, graph, width)
  const fits = (s: SelectSpec): boolean =>
    sqlBytes(shape.wrap([branch(s, 0, shape.cells)]).sql) <= DB_PLANT_READ_SQL_MAX_BYTES
  const parts = keyParts(specs, fits)
  const chunks = branchChunks(shape, parts, (p, q, c) => branch(p.spec, q, c))
  return {
    statements: chunks.map(({ query, items }) => ({ query, parts: items })),
    cellKeys: shape.cellKeys,
  }
}

/**
 * Every spec as the parts its one select reads (`of`: the spec's index): a spec of several keys whose single select is
 * over the byte ceiling is halved by whole key tuples until each part fits (lossless: the parts' rows are concatenated
 * back, so a row two parts' keys both match comes back once per part; key lookups deduplicate). A one-key part over the
 * ceiling stays whole and fails fast in `branchChunks`.
 */
function keyParts(specs: readonly SelectSpec[], fits: (s: SelectSpec) => boolean): SelectPart[] {
  const parts: SelectPart[] = []
  const visit = (spec: SelectSpec, of: number): void => {
    const halves = fits(spec) ? null : halvesOf(spec)
    if (halves === null) parts.push({ table: spec.table, spec, of })
    else for (const half of halves) visit(half, of)
  }
  for (const [of, spec] of specs.entries()) visit(spec, of)
  return parts
}

/** `spec` over each half of its keys, or null when it has fewer than two. */
function halvesOf(spec: SelectSpec): SelectSpec[] | null {
  switch (spec.match) {
    case 'exact':
      return halved(spec.tuples)?.map(tuples => ({ ...spec, tuples })) ?? null
    case 'contains':
      return halved(spec.keys)?.map(keys => ({ ...spec, keys })) ?? null
    case 'all':
      return null
    default:
      return unhandledMatch(spec)
  }
}

function halved<T>(items: NonEmpty<T>): NonEmpty<T>[] | null {
  const mid = Math.ceil(items.length / 2)
  const [first, ...left] = items.slice(0, mid)
  const [second, ...right] = items.slice(mid)
  if (first === undefined || second === undefined) return null
  return [
    [first, ...left],
    [second, ...right],
  ]
}

/** The predicate of one select, its columns lowered by `operand`. */
function whereOf(d: DbEngineSql, s: SelectSpec, operand: (column: string) => SqlOperand): string {
  switch (s.match) {
    case 'exact': {
      const [only, ...more] = s.tuples
      return s.on
        .map(columns => {
          const ops = mapNonEmpty(columns, operand)
          return ops.length === 1 && more.length === 0
            ? d.equals(ops[0], only[0])
            : d.inTuples(ops, s.tuples)
        })
        .join(' OR ')
    }
    case 'contains':
      return s.keyColumns.flatMap(c => s.keys.map(key => d.contains(operand(c), key))).join(' OR ')
    case 'all':
      return '1 = 1'
    default:
      return unhandledMatch(s)
  }
}

function unhandledMatch(spec: never): never {
  throw new DbPlantProtocolError(`unhandled select match ${JSON.stringify(spec)}`)
}

/** KU-3: one whole-table scan as a keyless `all` select (`DbPlant.scanRows`), or the catalog's refusal. */
export function tableScanSpec(
  graph: DbSchemaGraph,
  req: DbTableScan,
): Extract<DbRowSelectOutcome, { readonly kind: 'refused' }> | SelectSpec {
  const table = graph.tables.get(req.table)
  if (!table) return { kind: 'refused', reason: 'table_unknown' }
  if (!req.columns.every(c => table.columns.has(c)))
    return { kind: 'refused', reason: 'column_unknown' }
  const { columns } = req
  return { table: req.table, columns, match: 'all' }
}

/** Each selected row cut back to its own spec's columns (the batch pads every branch to the widest spec). */
const fitRows = (rows: SelectedRows, spec: SelectSpec): SelectedRows =>
  rows.map(r => r.slice(0, spec.columns.length))

/** The smallest and largest text-form value of one table's single key column (null: no row). */
export interface KeyBounds {
  readonly lo: string | null
  readonly hi: string | null
}

/** Batched key-bounds reads, one aggregate branch per table; results align with `specs`. */
export type KeyBoundsRead = (
  specs: readonly { readonly table: string; readonly column: string }[],
  signal: AbortSignal,
) => Promise<KeyBounds[]>

/** `MIN` / `MAX` over every row of each table, packed like `readSelectMany` under both engine ceilings. */
export const keyBoundsReader =
  (d: DbEngineSql, graph: DbSchemaGraph, query: QueryRows): KeyBoundsRead =>
  async (specs, signal) => {
    const out: KeyBounds[] = []
    const shape = selectShape(d, graph, 2)
    const chunks = branchChunks(shape, specs, ({ table, column }, q, [lo, hi]) => {
      const key = d.asText(columnSql(d, graph, table, column))
      const cells = `${q} AS ${d.ident('q')}, MIN(${key}) AS ${lo}, MAX(${key}) AS ${hi}`
      return `SELECT ${cells} FROM ${readFrom(d, graph, table)}`
    })
    for (const chunk of chunks) {
      const read = await query(chunk.query, 'keyBounds', signal)
      for (const [row, ...more] of parseTagged(read, chunk.items, shape.cellKeys, 'keyBounds')) {
        if (row === undefined || more.length > 0)
          throw new DbPlantProtocolError('keyBounds: expected one row per table')
        out.push({ lo: row[0]!, hi: row[1]! })
      }
    }
    return out
  }

const UNION = ' UNION ALL '
const sqlBytes = (sql: string): number => Buffer.byteLength(sql, 'utf8')

/** The `width` tagged cells of a batch select (`cells`: their quoted aliases) and its stream over `UNION ALL` branches. */
interface SelectShape {
  readonly cellKeys: readonly string[]
  readonly cells: readonly string[]
  readonly wrap: (branches: readonly string[]) => StreamQuery<string>
}

function selectShape(d: DbEngineSql, graph: DbSchemaGraph, width: number): SelectShape {
  const { streamRows } = DRIVERS[graph.engine].sql
  const cellKeys = Array.from({ length: width }, (_, i) => `c${i}`)
  const row = Object.fromEntries(['q', ...cellKeys].map(key => [key, `b.${d.ident(key)}`]))
  return {
    cellKeys,
    cells: cellKeys.map(d.ident),
    wrap: branches => streamQuery(streamRows, row, `(${branches.join(UNION)}) AS b`),
  }
}

/**
 * The batch as consecutive streamed reads: every item is a `UNION ALL` branch tagged with its index `q`
 * in its own select, exactly `width` text cells wide so the branches stay union-compatible on every engine. Items are
 * packed greedily in order under both ceilings.
 */
function branchChunks<T extends { readonly table: string }>(
  { cells, wrap }: SelectShape,
  items: readonly T[],
  branch: (item: T, q: number, cells: readonly string[]) => string,
): { readonly query: StreamQuery<string>; readonly items: readonly T[] }[] {
  const overhead = sqlBytes(wrap([]).sql)
  const cost = (sql: string): number => sqlBytes(UNION) + sqlBytes(sql)
  const chunks: { query: StreamQuery<string>; items: T[] }[] = []
  let open: { items: T[]; branches: string[]; bytes: number } | null = null
  const close = (): void => {
    if (open === null) return
    const query = wrap(open.branches)
    if (sqlBytes(query.sql) > DB_PLANT_READ_SQL_MAX_BYTES)
      throw new Error(
        `lab db plant: one select of ${open.items[0]!.table} is ${sqlBytes(query.sql)} bytes, over the ` +
          `${DB_PLANT_READ_SQL_MAX_BYTES}-byte engine argv ceiling (DB_PLANT_READ_SQL_MAX_BYTES)`,
      )
    chunks.push({ query, items: open.items })
    open = null
  }
  for (const s of items) {
    if (open !== null) {
      const grown = open.bytes + cost(branch(s, open.branches.length, cells))
      if (
        open.branches.length >= DB_PLANT_READ_MAX_COMPOUND_TERMS ||
        grown > DB_PLANT_READ_SQL_MAX_BYTES
      )
        close()
    }
    if (open === null) open = { items: [], branches: [], bytes: overhead - cost('') }
    const b = branch(s, open.branches.length, cells)
    open.items.push(s)
    open.branches.push(b)
    open.bytes += cost(b)
  }
  close()
  return chunks
}

/** Split the tagged rows of one select back per item (a row tagged outside the select is a protocol error). */
function parseTagged(
  rows: readonly StreamRecord<string>[],
  items: readonly unknown[],
  cellKeys: readonly string[],
  what: string,
): SelectedRows[] {
  const out: SelectedRows[] = items.map(() => [])
  for (const r of rows) {
    const q = Number(integerOf(r, 'q', what))
    if (items[q] === undefined)
      throw new DbPlantProtocolError(`${what}.q: ${q} is outside the batch`)
    out[q]!.push(cellKeys.map(key => r[key]!))
  }
  return out
}

/** Deduplicated specs of one batch: identical reads of several walks / requests share one branch. */
class SpecBatch {
  private readonly index = new Map<string, number>()
  private readonly specs: SelectSpec[] = []
  private results: SelectedRows[] = []

  add(spec: SelectSpec): string {
    const key = JSON.stringify(spec)
    if (!this.index.has(key)) {
      this.index.set(key, this.specs.length)
      this.specs.push(spec)
    }
    return key
  }

  async run(read: ReadMany, signal: AbortSignal): Promise<void> {
    this.results = this.specs.length === 0 ? [] : await read(this.specs, signal)
  }

  rows(key: string): SelectedRows {
    const at = this.index.get(key)
    const rows = at === undefined ? undefined : this.results[at]
    if (rows === undefined) throw new Error(`lab db plant: batched read ${key} was never run`)
    return rows
  }
}

export const singlePkOf = (graph: DbSchemaGraph, table: string): string | null => {
  const pk = graph.tables.get(table)?.primaryKey ?? []
  return pk.length === 1 ? pk[0]! : null
}

/** A foreign key naming its parent by the parent's own single primary key, which its component `key` holds. */
export interface DbKeyedForeignKey extends DbGraphForeignKey {
  readonly key: DbFkColumn
}

function keyedFk(graph: DbSchemaGraph, fk: DbForeignKey): DbKeyedForeignKey | null {
  if (fk.target !== 'in_graph') return null
  const parentPk = singlePkOf(graph, fk.refTable)
  const key = fk.columns.find(c => c.refColumn === parentPk)
  return key === undefined ? null : { ...fk, key }
}

/**
 * The FKs of `t` a walk follows: each to its parent's own single primary key. A composite FK whose key column is also a
 * single-column FK to the same parent adds no edge (the single one holds whatever the other components are).
 */
export function walkableFksOf(graph: DbSchemaGraph, t: DbTableSchema): DbKeyedForeignKey[] {
  const fks = t.foreignKeys.flatMap(f => keyedFk(graph, f) ?? [])
  const subsumes = (s: DbKeyedForeignKey, f: DbKeyedForeignKey): boolean =>
    s.columns.length === 1 && s.key.column === f.key.column && s.refTable === f.refTable
  return fks.filter(f => f.columns.length === 1 || !fks.some(s => subsumes(s, f)))
}

/** The FKs of `t` no walk can follow (they reference something other than a parent's single primary key). */
export const unwalkableFksOf = (graph: DbSchemaGraph, t: DbTableSchema): DbForeignKey[] =>
  t.foreignKeys.filter(f => keyedFk(graph, f) === null)

/** The FKs of `t` to the graph's table `parent`. */
export const fksTo = (t: DbTableSchema, parent: string): DbGraphForeignKey[] =>
  t.foreignKeys.flatMap(f => (f.target === 'in_graph' && f.refTable === parent ? [f] : []))

/** A one-column foreign key to a table of the graph. */
export interface DbSingleForeignKey extends DbFkColumn {
  readonly refTable: string
}

/** The one-column FKs of `t` to tables of the graph: the only ones an identity or tenant-root hop follows. */
export const singleFksOf = (t: DbTableSchema | undefined): DbSingleForeignKey[] =>
  (t?.foreignKeys ?? []).flatMap(f =>
    f.target === 'in_graph' && f.columns.length === 1
      ? [{ refTable: f.refTable, ...f.columns[0] }]
      : [],
  )

/** Every column of some FK of `fks`: what a read needs to follow them from a row. */
export const fkColumnsOf = (fks: readonly DbForeignKey[]): string[] => [
  ...new Set(fks.flatMap(f => f.columns.map(c => c.column))),
]

/** Whether a row references a parent through `fk` at all (`MATCH SIMPLE`: no component is NULL). */
export const fkHeld = (fk: DbForeignKey, cell: (column: string) => string | null): boolean =>
  fk.columns.every(c => cell(c.column) !== null)

/** The primary key of the parent row `fk` references, or null when the row references none. */
export const fkParentPk = (
  fk: DbKeyedForeignKey,
  cell: (column: string) => string | null,
): string | null => (fkHeld(fk, cell) ? cell(fk.key.column) : null)

/** One read row's cells by column (a column outside `columns` reads as NULL). */
export const cellReader =
  (columns: readonly string[], row: readonly (string | null)[]) =>
  (column: string): string | null =>
    row[columns.indexOf(column)] ?? null

/** The single primary key `fk`'s whole tuple can look its parent row up for, or null. */
function parentPkOf(graph: DbSchemaGraph, fk: DbGraphForeignKey): string | null {
  const parent = graph.tables.get(fk.refTable)
  const named = fk.columns.every(c => parent?.columns.has(c.refColumn))
  return named ? singlePkOf(graph, fk.refTable) : null
}

/** Whether `t` holds a composite FK whose parent rows no single key names: owned inserts refuse it. */
export const holdsUnkeyedComposite = (graph: DbSchemaGraph, t: DbTableSchema): boolean =>
  t.foreignKeys.some(
    f => f.columns.length > 1 && (f.target !== 'in_graph' || parentPkOf(graph, f) === null),
  )

function tableSchemaOf(graph: DbSchemaGraph, table: string): DbTableSchema {
  const schema = graph.tables.get(table)
  if (schema === undefined)
    throw new Error(`lab db plant: ${JSON.stringify(table)} is no table of the schema graph`)
  return schema
}

/** The graph's table `table` as SQL reads, updates or deletes from it (`DbEngineSql.readFrom`). */
export const readFrom = (d: DbEngineSql, graph: DbSchemaGraph, table: string): string =>
  d.readFrom(tableSchemaOf(graph, table).relation)

/** The graph's table `table` as SQL inserts into it (`DbEngineSql.insertInto`). */
export const insertInto = (d: DbEngineSql, graph: DbSchemaGraph, table: string): string =>
  d.insertInto(tableSchemaOf(graph, table).relation)

/** Why a read claiming EVERY row of the database covers less (tables the session may not read), or null. */
export const unreadableTablesOf = (graph: DbSchemaGraph): string | null =>
  graph.unreadableTables.size === 0
    ? null
    : `unreadable_tables:${[...graph.unreadableTables].sort().join(',')}`

/** `column` of `table` as the operand the driver's text forms and comparisons take (`DbColumnSchema.form`). */
export function columnSql(
  d: DbEngineSql,
  graph: DbSchemaGraph,
  table: string,
  column: string,
): SqlOperand {
  const schema = tableSchemaOf(graph, table).columns.get(column)
  if (schema === undefined)
    throw new Error(`lab db plant: ${JSON.stringify([table, column])} is no column of the graph`)
  return d.column(column, schema.form)
}

export const rowKey = (row: DbRowRef): string => JSON.stringify([row.table, row.pk])

/** Every row an outbound FK closure reaches, or why the walk fails closed. */
export type Closure =
  | { readonly kind: 'rows'; readonly rows: readonly DbRowRef[] }
  | { readonly kind: 'refused'; readonly reason: DbPlantRefusal }

interface Walk {
  frontier: DbRowRef[]
  readonly seen: Set<string>
  readonly rows: DbRowRef[]
  done: Closure | null
}

/** The one read of every FK cell of `row`, or null when its table has no single key or no FK. */
function fkCellsSpec(graph: DbSchemaGraph, row: DbRowRef): SelectSpec | null {
  const pk = singlePkOf(graph, row.table)
  const columns = fkColumnsOf(graph.tables.get(row.table)?.foreignKeys ?? [])
  return pk === null || columns.length === 0 ? null : keyedSpec(row.table, [[pk, row.pk]], columns)
}

/** The parent row one FK of a read row names: none, its key itself, the read answering its key, or a refusal. */
type FkParent =
  | { readonly kind: 'none' }
  | { readonly kind: 'key'; readonly pk: string }
  | { readonly kind: 'lookup'; readonly spec: SelectSpec }
  | { readonly kind: 'refused'; readonly reason: DbPlantRefusal }

function parentOf(
  graph: DbSchemaGraph,
  fk: DbForeignKey,
  cell: (column: string) => string | null,
): FkParent {
  if (!fkHeld(fk, cell)) return { kind: 'none' }
  const keyed = keyedFk(graph, fk)
  if (keyed !== null) return { kind: 'key', pk: cell(keyed.key.column)! }
  const parentPk = fk.target === 'in_graph' ? parentPkOf(graph, fk) : null
  if (fk.target !== 'in_graph' || parentPk === null) {
    const reason = fk.columns.length === 1 ? 'no_single_primary_key' : 'composite_foreign_key'
    return { kind: 'refused', reason }
  }
  const tuple = mapNonEmpty(fk.columns, c => [c.refColumn, cell(c.column)!] as const)
  return { kind: 'lookup', spec: keyedSpec(fk.refTable, tuple, [parentPk]) }
}

/**
 * The outbound FK closure of every distinct start row (keyed by `rowKey`), walked in lockstep: each level costs one
 * batched read of the frontier rows' FK cells plus one of the parents a tuple other than their primary key names. Per
 * walk the rows are visited in FIFO order, so the first refusal is the one a row-at-a-time walk returns: a non-NULL
 * foreign key to a table with no single primary key, or one that does not resolve to exactly one parent row, fails that
 * walk closed.
 */
export async function walkClosures(
  graph: DbSchemaGraph,
  starts: readonly DbRowRef[],
  read: ReadMany,
  signal: AbortSignal,
): Promise<Map<string, Closure>> {
  const walks = new Map<string, Walk>()
  for (const start of starts)
    if (!walks.has(rowKey(start)))
      walks.set(rowKey(start), { frontier: [start], seen: new Set(), rows: [], done: null })
  for (;;) {
    const level: { walk: Walk; rows: DbRowRef[] }[] = []
    for (const walk of walks.values()) {
      if (walk.done !== null) continue
      const rows = walk.frontier.filter(r => !walk.seen.has(rowKey(r)) && walk.seen.add(rowKey(r)))
      level.push({ walk, rows })
    }
    if (level.length === 0) break
    const cells = new SpecBatch()
    const parents = new SpecBatch()
    const specs = level.flatMap(({ rows }) => rows.flatMap(row => fkCellsSpec(graph, row) ?? []))
    for (const spec of specs) cells.add(spec)
    await cells.run(read, signal)
    for (const spec of specs) {
      const [found, ...more] = cells.rows(cells.add(spec))
      if (found === undefined || more.length > 0) continue
      for (const fk of graph.tables.get(spec.table)!.foreignKeys) {
        const parent = parentOf(graph, fk, cellReader(spec.columns, found))
        if (parent.kind === 'lookup') parents.add(parent.spec)
      }
    }
    await parents.run(read, signal)
    for (const { walk, rows } of level) walk.done = advance(graph, walk, rows, cells, parents)
  }
  return new Map([...walks].map(([key, walk]) => [key, walk.done!]))
}

/** Visit one level of `walk` in order; the walk's verdict once it refuses or runs out of rows, else null. */
function advance(
  graph: DbSchemaGraph,
  walk: Walk,
  rows: readonly DbRowRef[],
  cells: SpecBatch,
  parents: SpecBatch,
): Closure | null {
  const next: DbRowRef[] = []
  for (const row of rows) {
    walk.rows.push(row)
    if (singlePkOf(graph, row.table) === null)
      return { kind: 'refused', reason: 'no_single_primary_key' }
    const spec = fkCellsSpec(graph, row)
    if (spec === null) continue
    const [found, ...copies] = cells.rows(cells.add(spec))
    if (found === undefined || copies.length > 0) return { kind: 'refused', reason: 'row_absent' }
    for (const fk of graph.tables.get(row.table)!.foreignKeys) {
      const parent = parentOf(graph, fk, cellReader(spec.columns, found))
      switch (parent.kind) {
        case 'none':
          break
        case 'refused':
          return parent
        case 'key':
          next.push({ table: fk.refTable, pk: parent.pk })
          break
        case 'lookup': {
          const [only, ...more] = parents.rows(parents.add(parent.spec))
          const pk = more.length === 0 ? only?.[0] : null
          if (pk === null || pk === undefined) return { kind: 'refused', reason: 'row_absent' }
          next.push({ table: fk.refTable, pk })
          break
        }
        default:
          return assertNever(parent)
      }
    }
  }
  walk.frontier = next
  return next.length === 0 ? { kind: 'rows', rows: walk.rows } : null
}

/** The `rowKey`s of the cross-tenant scopes' tenant root rows that exist (ONE batched read; key-less roots skip). */
export async function existingRoots(
  graph: DbSchemaGraph,
  scopes: readonly DbPlantScope[],
  read: ReadMany,
  signal: AbortSignal,
): Promise<Set<string>> {
  const batch = new SpecBatch()
  const roots = new Map<string, string>()
  for (const scope of scopes) {
    if (scope.kind !== 'cross_tenant') continue
    const root = scope.tenantRoot
    const pk = singlePkOf(graph, root.table)
    if (pk === null) continue
    roots.set(rowKey(root), batch.add(keyedSpec(root.table, [[pk, root.pk]], [pk])))
  }
  await batch.run(read, signal)
  return new Set([...roots].filter(([, spec]) => batch.rows(spec).length === 1).map(([k]) => k))
}

/**
 * Null when `start`'s walked closure sits under exactly the scope's tenant root (intra-tenant scope skips it):
 * the root must have a single primary key and exist, the closure must not refuse, and the root table rows it reaches
 * must be exactly that root.
 */
export function scopeVerdict(
  graph: DbSchemaGraph,
  scope: DbPlantScope,
  roots: ReadonlySet<string>,
  closures: ReadonlyMap<string, Closure>,
  start: DbRowRef,
): DbPlantRefusal | null {
  switch (scope.kind) {
    case 'intra_tenant':
      return null
    case 'cross_tenant': {
      const root = scope.tenantRoot
      if (singlePkOf(graph, root.table) === null) return 'no_single_primary_key'
      if (!roots.has(rowKey(root))) return 'tenant_root_absent'
      const closure = closures.get(rowKey(start))
      if (closure === undefined) throw new Error(`lab db plant: ${rowKey(start)} was never walked`)
      if (closure.kind === 'refused') return closure.reason
      const pks = new Set(closure.rows.filter(r => r.table === root.table).map(r => r.pk))
      if (pks.size === 0) return 'tenant_unattributed'
      return pks.size === 1 && pks.has(root.pk) ? null : 'multi_tenant_closure'
    }
    default:
      return assertNever(scope)
  }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled DbPlant variant ${JSON.stringify(value)}`)
}
