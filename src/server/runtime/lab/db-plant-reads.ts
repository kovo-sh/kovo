/**
 * Batched catalog-row reads of the lab DB plant (`layer: runtime`, `db-plant.ts` sibling). Every read the plant issues
 * is a `SelectSpec` (rows of one table where any key column matches any of its keys); any number of specs ride as few
 * engine `exec`s as the engine's physical limits allow, each a single `SELECT` of one JSON cell over a `UNION ALL` of
 * tagged branches (at most `DB_PLANT_READ_MAX_COMPOUND_TERMS` branches and `DB_PLANT_READ_SQL_MAX_BYTES` of SQL, the
 * one argv string the client receives), so a large schema costs a handful of container spawns instead of one per query. FK-closure walks advance level by level across every start
 * row at once (one batch per level) with the exact first-refusal order of a FIFO walk; the scope verdict over a walked
 * closure is pure. Identifiers are catalog names quoted per engine and every value is hex-encoded by the dialect.
 */
import {
  DB_PLANT_READ_MAX_COMPOUND_TERMS,
  DB_PLANT_READ_SQL_MAX_BYTES,
} from '../../core/budgets/run-safety-budgets-lab.ts'
import type { dialectOf } from './db-plant-dialects.ts'
import type {
  DbPlantRefusal,
  DbPlantScope,
  DbRowRef,
  DbRowSelectOutcome,
  DbSchemaGraph,
  DbTableScan,
} from './db-plant.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

type Dialect = ReturnType<typeof dialectOf>

/** The DB client answered with something other than the one JSON cell the query shapes. */
export class DbPlantProtocolError extends Error {
  static {
    brandAcrossModuleCopies(this, 'DbPlantProtocolError')
  }

  constructor(detail: string) {
    super(`DbPlant protocol error: ${detail}`)
    this.name = 'DbPlantProtocolError'
  }
}

export type JsonRow = Readonly<Record<string, unknown>>

export function rowsOf(stdout: string, what: string): JsonRow[] {
  let parsed: unknown
  try {
    parsed = JSON.parse(stdout.trim())
  } catch (err) {
    throw new DbPlantProtocolError(`${what}: not one JSON cell (${(err as Error).message})`)
  }
  if (!Array.isArray(parsed)) throw new DbPlantProtocolError(`${what}: expected a JSON array`)
  return parsed.map(row => {
    if (typeof row !== 'object' || row === null || Array.isArray(row))
      throw new DbPlantProtocolError(`${what}: expected JSON object rows`)
    return row as JsonRow
  })
}

export function str(row: JsonRow, key: string, what: string): string {
  const v = row[key]
  if (typeof v !== 'string') throw new DbPlantProtocolError(`${what}.${key}: expected a string`)
  return v
}

export function nullableStr(row: JsonRow, key: string, what: string): string | null {
  return row[key] === null ? null : str(row, key, what)
}

export function num(row: JsonRow, key: string, what: string): number {
  const v = row[key]
  if (typeof v !== 'number' || !Number.isSafeInteger(v))
    throw new DbPlantProtocolError(`${what}.${key}: expected an integer`)
  return v
}

/**
 * Text values of `columns` on every row of `table` where any of `keyColumns` matches any of `keys` (`exact`: binary
 * equality; `contains`: binary containment of a key in the cell's text form; `all`: every row, the keys unread). Several keys ride ONE branch (one table scan), so a many-value probe of a table costs one compound term.
 */
export interface SelectSpec {
  readonly table: string
  readonly keyColumns: readonly [string, ...string[]]
  readonly keys: readonly [string, ...string[]]
  readonly columns: readonly string[]
  readonly match: 'exact' | 'contains' | 'all'
}

export type SelectedRows = (string | null)[][]

/** Runs any number of specs through `readSelectMany`; results align with `specs` (no exec for an empty batch). */
export type ReadMany = (
  specs: readonly SelectSpec[],
  signal: AbortSignal,
) => Promise<SelectedRows[]>

/** Runs ONE read statement inside the DB container and resolves its validated JSON rows. */
export type QueryRows = (sql: string, what: string, signal: AbortSignal) => Promise<JsonRow[]>

/**
 * Every spec of a batch read in order through consecutive engine reads, each packed up to both physical ceilings
 * (SQLite's compound-SELECT term limit, the kernel's per-argv-string byte limit); results align with `specs`. The split
 * is lossless (each spec part rides exactly one read, `keyParts`), so no truncation telemetry applies; a one-key spec
 * whose select alone is over the byte ceiling cannot be split and fails fast before any exec.
 */
export async function readSelectMany(
  d: Dialect,
  specs: readonly SelectSpec[],
  query: QueryRows,
  signal: AbortSignal,
): Promise<SelectedRows[]> {
  const out: SelectedRows[] = specs.map(() => [])
  const width = Math.max(1, ...specs.map(s => s.columns.length))
  const branch = (s: SelectSpec, q: number, cells: readonly string[]): string => {
    const matches = matcherOf(d, s.match)
    const values = cells.map((alias, i) => {
      const column = s.columns[i]
      return `${d.asText(column === undefined ? 'NULL' : d.ident(column))} AS ${alias}`
    })
    const [only, ...more] = s.keys
    // A multi-key exact match is one binary `IN (...)` per key column (same semantics as `equals` OR-ed per key).
    const where = (
      s.match === 'exact' && more.length > 0
        ? s.keyColumns.map(k => d.inValues(d.ident(k), [only, ...more]))
        : s.keyColumns.flatMap(k => s.keys.map(key => matches(d.ident(k), key)))
    ).join(' OR ')
    return `SELECT ${q} AS ${d.ident('q')}, ${values.join(', ')} FROM ${d.ident(s.table)} WHERE ${where}`
  }
  const { cells, wrap } = selectShape(d, width)
  const fits = (s: SelectSpec): boolean =>
    sqlBytes(wrap([branch(s, 0, cells)])) <= DB_PLANT_READ_SQL_MAX_BYTES
  const parts = keyParts(specs, fits)
  const chunks = branchChunks(d, parts, width, (p, q, c) => branch(p.spec, q, c))
  const results = await mapInFlight(chunks, chunk => query(chunk.sql, 'select', signal))
  // Folded back in chunk order, so the rows of a split spec concatenate exactly as a serial read would.
  for (const [i, chunk] of chunks.entries())
    for (const [at, r] of parseTagged(results[i]!, chunk.items, width, 'select').entries()) {
      const { spec, of } = chunk.items[at]!
      out[of]!.push(...fitRows(r, spec))
    }
  return out
}

/**
 * Every spec as the parts its one select reads (`of`: the spec's index): a multi-key spec whose single select is over
 * the byte ceiling is halved by keys until each part fits (lossless: the parts' rows are concatenated back, so a row
 * two parts' keys both match comes back once per part; key lookups deduplicate). A one-key part over the ceiling stays
 * whole and fails fast in `branchChunks`.
 */
function keyParts(
  specs: readonly SelectSpec[],
  fits: (s: SelectSpec) => boolean,
): { readonly table: string; readonly spec: SelectSpec; readonly of: number }[] {
  const parts: { table: string; spec: SelectSpec; of: number }[] = []
  const visit = (spec: SelectSpec, of: number): void => {
    const [first, ...rest] = spec.keys
    if (rest.length === 0 || fits(spec)) {
      parts.push({ table: spec.table, spec, of })
      return
    }
    const mid = Math.ceil(spec.keys.length / 2)
    visit({ ...spec, keys: [first, ...rest.slice(0, mid - 1)] }, of)
    visit({ ...spec, keys: [rest[mid - 1]!, ...rest.slice(mid)] }, of)
  }
  for (const [of, spec] of specs.entries()) visit(spec, of)
  return parts
}

/** The dialect predicate of one select match mode. */
function matcherOf(
  d: Dialect,
  match: SelectSpec['match'],
): (column: string, value: string) => string {
  switch (match) {
    case 'exact':
      return d.equals
    case 'contains':
      return d.contains
    case 'all':
      return () => '1 = 1'
    default:
      throw new DbPlantProtocolError(
        `unhandled select match ${JSON.stringify(match satisfies never)}`,
      )
  }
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
  return { table: req.table, keyColumns: [columns[0]], keys: [''], columns, match: 'all' }
}

/** Each selected row cut back to its own spec's columns (the batch pads every branch to the widest spec). */
const fitRows = (rows: SelectedRows, spec: SelectSpec): SelectedRows =>
  rows.map(r => r.slice(0, spec.columns.length))

/** The text-form key range of one table's single key column: every row's key lies in `[lo, hi]` (null: no row). */
export interface KeyBoundsSpec {
  readonly table: string
  readonly column: string
}

export interface KeyBounds {
  readonly lo: string | null
  readonly hi: string | null
}

/** Batched `KeyBoundsSpec` reads (one aggregate branch per table); results align with `specs`. */
export type KeyBoundsRead = (
  specs: readonly KeyBoundsSpec[],
  signal: AbortSignal,
) => Promise<KeyBounds[]>

/**
 * The smallest and largest text-form key of each table (`MIN` / `MAX` over every row, so no row sample is capped),
 * packed like `readSelectMany` under both engine ceilings; results align with `specs`.
 */
export async function readKeyBounds(
  d: Dialect,
  specs: readonly KeyBoundsSpec[],
  query: QueryRows,
  signal: AbortSignal,
): Promise<KeyBounds[]> {
  const out: KeyBounds[] = []
  const branch = (s: KeyBoundsSpec, q: number, cells: readonly string[]): string => {
    const key = d.asText(d.ident(s.column))
    return `SELECT ${q} AS ${d.ident('q')}, MIN(${key}) AS ${cells[0]}, MAX(${key}) AS ${cells[1]} FROM ${d.ident(s.table)}`
  }
  const chunks = branchChunks(d, specs, 2, branch)
  const results = await mapInFlight(chunks, chunk => query(chunk.sql, 'keyBounds', signal))
  for (const [i, chunk] of chunks.entries())
    for (const rows of parseTagged(results[i]!, chunk.items, 2, 'keyBounds')) {
      if (rows.length !== 1)
        throw new DbPlantProtocolError(`keyBounds: ${rows.length} rows for one table`)
      out.push({ lo: rows[0]![0]!, hi: rows[0]![1]! })
    }
  return out
}

/** Independent engine reads of one batch kept in flight at once (each is one container exec). */
const READS_IN_FLIGHT = 4

/**
 * `run` over every item with at most `READS_IN_FLIGHT` pending at once; results align with `items`. The first
 * rejection (a failed read or an abort) rejects the whole batch and stops launching further reads.
 */
async function mapInFlight<T, R>(items: readonly T[], run: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array<R>(items.length)
  let next = 0
  let failed = false
  const lane = async (): Promise<void> => {
    while (!failed && next < items.length) {
      const at = next++
      try {
        out[at] = await run(items[at]!)
      } catch (err) {
        failed = true
        throw err
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(READS_IN_FLIGHT, items.length) }, lane))
  return out
}

const UNION = ' UNION ALL '
const sqlBytes = (sql: string): number => Buffer.byteLength(sql, 'utf8')

/** The `width` tagged cell aliases of a batch select and its one-JSON-cell wrapper over `UNION ALL` branches. */
function selectShape(
  d: Dialect,
  width: number,
): { readonly cells: readonly string[]; readonly wrap: (branches: readonly string[]) => string } {
  const cells = Array.from({ length: width }, (_, i) => d.ident(`c${i}`))
  const pairs = [
    ['q', `b.${d.ident('q')}`] as const,
    ...cells.map((alias, i) => [`c${i}`, `b.${alias}`] as const),
  ]
  return { cells, wrap: branches => d.jsonRows(pairs, `(${branches.join(UNION)}) AS b`) }
}

/**
 * The batch as consecutive `SELECT`s of one JSON cell: every item is a `UNION ALL` branch tagged with its index `q`
 * in its own select, exactly `width` text cells wide so the branches stay union-compatible on every engine. Items are
 * packed greedily in order under both ceilings.
 */
function branchChunks<T extends { readonly table: string }>(
  d: Dialect,
  items: readonly T[],
  width: number,
  branch: (item: T, q: number, cells: readonly string[]) => string,
): { readonly sql: string; readonly items: readonly T[] }[] {
  const { cells, wrap } = selectShape(d, width)
  const overhead = sqlBytes(wrap([]))
  const chunks: { sql: string; items: T[] }[] = []
  let open: { items: T[]; branches: string[]; bytes: number } | null = null
  const close = (): void => {
    if (open === null) return
    const sql = wrap(open.branches)
    if (sqlBytes(sql) > DB_PLANT_READ_SQL_MAX_BYTES)
      throw new Error(
        `lab db plant: one select of ${open.items[0]!.table} is ${sqlBytes(sql)} bytes, over the ` +
          `${DB_PLANT_READ_SQL_MAX_BYTES}-byte engine argv ceiling (DB_PLANT_READ_SQL_MAX_BYTES)`,
      )
    chunks.push({ sql, items: open.items })
    open = null
  }
  for (const s of items) {
    if (open !== null) {
      const grown = open.bytes + sqlBytes(UNION) + sqlBytes(branch(s, open.branches.length, cells))
      if (
        open.branches.length >= DB_PLANT_READ_MAX_COMPOUND_TERMS ||
        grown > DB_PLANT_READ_SQL_MAX_BYTES
      )
        close()
    }
    if (open === null) open = { items: [], branches: [], bytes: overhead - sqlBytes(UNION) }
    const b = branch(s, open.branches.length, cells)
    open.items.push(s)
    open.branches.push(b)
    open.bytes += sqlBytes(UNION) + sqlBytes(b)
  }
  close()
  return chunks
}

/** Split the tagged rows of one select back per item (a row tagged outside the select is a protocol error). */
function parseTagged(
  rows: readonly JsonRow[],
  items: readonly unknown[],
  width: number,
  what: string,
): SelectedRows[] {
  const out: SelectedRows[] = items.map(() => [])
  for (const r of rows) {
    const q = num(r, 'q', what)
    if (items[q] === undefined)
      throw new DbPlantProtocolError(`${what}.q: ${q} is outside the batch`)
    out[q]!.push(Array.from({ length: width }, (_, i) => nullableStr(r, `c${i}`, what)))
  }
  return out
}

/** Deduplicated specs of one batch: identical reads of several walks / requests share one branch. */
class SpecBatch {
  private readonly index = new Map<string, number>()
  private readonly specs: SelectSpec[] = []
  private results: SelectedRows[] = []

  add(spec: SelectSpec): string {
    const key = JSON.stringify([spec.table, spec.keyColumns, spec.keys, spec.columns, spec.match])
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

/**
 * The outbound FK closure of every distinct start row (keyed by `rowKey`), walked in lockstep: each level costs one
 * batched read of the frontier rows' FK cells plus one of the parents referenced by a non-key column. Per walk the
 * rows are visited in FIFO order, so the first refusal is the one a row-at-a-time walk returns: a composite foreign
 * key, or an FK value that does not resolve to exactly one parent row, fails that walk closed.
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
    for (const { rows } of level)
      for (const row of rows) {
        const t = graph.tables.get(row.table)
        const pk = singlePkOf(graph, row.table)
        if (t === undefined || pk === null || t.compositeForeignKeys > 0) continue
        if (t.foreignKeys.length === 0) continue
        const columns = t.foreignKeys.map(f => f.column)
        cells.add({ table: row.table, keyColumns: [pk], keys: [row.pk], columns, match: 'exact' })
      }
    await cells.run(read, signal)
    const fkCells = (row: DbRowRef): SelectedRows => {
      const t = graph.tables.get(row.table)!
      const pk = singlePkOf(graph, row.table)!
      const columns = t.foreignKeys.map(f => f.column)
      return cells.rows(
        cells.add({ table: row.table, keyColumns: [pk], keys: [row.pk], columns, match: 'exact' }),
      )
    }
    const parents = new SpecBatch()
    const parentSpec = (refTable: string, refColumn: string, value: string, parentPk: string) =>
      ({
        table: refTable,
        keyColumns: [refColumn],
        keys: [value],
        columns: [parentPk],
        match: 'exact',
      }) as const
    for (const { rows } of level)
      for (const row of rows) {
        const t = graph.tables.get(row.table)
        const pk = singlePkOf(graph, row.table)
        if (t === undefined || pk === null || t.compositeForeignKeys > 0) continue
        if (t.foreignKeys.length === 0) continue
        const found = fkCells(row)
        if (found.length !== 1) continue
        for (const [i, fk] of t.foreignKeys.entries()) {
          const value = found[0]![i]
          const parentPk = singlePkOf(graph, fk.refTable)
          if (value === null || value === undefined || parentPk === null) continue
          if (fk.refColumn !== parentPk)
            parents.add(parentSpec(fk.refTable, fk.refColumn, value, parentPk))
        }
      }
    await parents.run(read, signal)
    for (const { walk, rows } of level) {
      walk.done = advance(graph, walk, rows, fkCells, (refTable, refColumn, value, parentPk) =>
        parents.rows(parents.add(parentSpec(refTable, refColumn, value, parentPk))),
      )
    }
  }
  return new Map([...walks].map(([key, walk]) => [key, walk.done!]))
}

/** Visit one level of `walk` in order; the walk's verdict once it refuses or runs out of rows, else null. */
function advance(
  graph: DbSchemaGraph,
  walk: Walk,
  rows: readonly DbRowRef[],
  fkCells: (row: DbRowRef) => SelectedRows,
  parentRows: (
    refTable: string,
    refColumn: string,
    value: string,
    parentPk: string,
  ) => SelectedRows,
): Closure | null {
  const next: DbRowRef[] = []
  for (const row of rows) {
    walk.rows.push(row)
    const t = graph.tables.get(row.table)
    if (t === undefined || singlePkOf(graph, row.table) === null)
      return { kind: 'refused', reason: 'no_single_primary_key' }
    if (t.compositeForeignKeys > 0) return { kind: 'refused', reason: 'composite_foreign_key' }
    if (t.foreignKeys.length === 0) continue
    const cells = fkCells(row)
    if (cells.length !== 1) return { kind: 'refused', reason: 'row_absent' }
    for (const [i, fk] of t.foreignKeys.entries()) {
      const value = cells[0]![i]!
      if (value === null) continue
      const parentPk = singlePkOf(graph, fk.refTable)
      if (parentPk === null) return { kind: 'refused', reason: 'no_single_primary_key' }
      const parents =
        fk.refColumn === parentPk
          ? [[value]]
          : parentRows(fk.refTable, fk.refColumn, value, parentPk)
      const parent = parents.length === 1 ? parents[0]![0] : null
      if (parent === null || parent === undefined) return { kind: 'refused', reason: 'row_absent' }
      next.push({ table: fk.refTable, pk: parent })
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
    const spec = { table: root.table, keyColumns: [pk], keys: [root.pk], columns: [pk] } as const
    roots.set(rowKey(root), batch.add({ ...spec, match: 'exact' }))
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
  throw new Error(`Unhandled DbPlant scope ${JSON.stringify(value)}`)
}
