/**
 * Track D3: the key-scoped row locates of the lab databases (`layer: runtime`), split out of `db-row-snapshot.ts`. None
 * reads a table whole to find a row, so a lab of any size and any number of databases answers:
 *   - `locateAddressedRow`: the ONE row keyed by any of a request's candidate keys (`WHERE <pk> IN (...)`, every value
 *     hex-encoded by the dialect) over every single-key table of every database. Two rows, in one table, two tables or
 *     two databases, are `ambiguous`; one unreadable database refuses the whole locate (the second row may sit there);
 *   - `locateOwnedRowKeys`: the rows of one table a persona's live anchors reach through declared FKs, the candidates its
 *     live custody walk (`lab-db-seed-adoption-fk-walk.ts`) can prove, however many (a composite-key row by its
 *     `compositeRowPk`). It proves nothing: the caller captures the ones it claims.
 *   - `scanGrantRowsOf`: every row of every table (keyed or not) of every database, for the caller to reduce host-side
 *     before anything is signed; a keyless table the grant walk cannot hop through is named, never claimed covered.
 * Never throws (a typed refusal; an aborted read is `read_aborted`) and never branches on a table or column name.
 */
import type {
  DbOmittedTable,
  DbRowObservation,
  DbRowValueClass,
} from '../../host-db-snapshot-log.ts'
import type { DbPlant, DbRowRef, DbSchemaGraph } from './db-plant.ts'
import {
  type DbKeyedForeignKey,
  singlePkOf,
  unreadableTablesOf,
  walkableFksOf,
} from './db-plant-reads.ts'
import {
  readTableRows,
  type AddressedRowLocation,
  type CreatePlant,
  type DbLocateFailure,
  type DbRowRead,
  type DbSnapshotOwnershipContext,
  type OwnedRowKeys,
} from './db-row-snapshot.ts'
import { readRowKey } from './lab-db-row-frontier.ts'
import {
  observeRow,
  resolveLiveRowOwnership,
  selectWhole,
  wholeRowColumns,
} from './lab-db-row-ownership.ts'
import { rowKey } from './lab-db-seed-adoption-fk-walk.ts'

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** `body` with every thrown read error as the typed failure it is. */
async function readOr<T>(
  signal: AbortSignal,
  body: () => Promise<T>,
): Promise<T | DbLocateFailure> {
  try {
    return await body()
  } catch (err) {
    if (signal.aborted) return { kind: 'truncated', cause: 'read_aborted' }
    const why = err instanceof Error ? err.message : String(err)
    return { kind: 'refused', reason: `read_failed: ${why}` }
  }
}

/** One database's addressed row (a key matching several rows of one table is `multiple_rows` too). */
async function addressedIn(
  { plantIndex, plant, graph }: CreatePlant,
  pks: readonly [string, ...string[]],
  signal: AbortSignal,
): Promise<AddressedRowLocation> {
  const unreadable = unreadableTablesOf(graph)
  if (unreadable !== null) return { kind: 'refused', reason: unreadable }
  const keyed = [...graph.tables.keys()].sort(byText).flatMap(table => {
    const column = singlePkOf(graph, table)
    return column === null ? [] : [{ table, columns: [column], values: pks }]
  })
  return plant.readSnapshot(signal, async (view): Promise<AddressedRowLocation> => {
    const outs = await view.lookupKeys(keyed, signal)
    if (outs.length !== keyed.length) return { kind: 'truncated', cause: 'count_mismatch' }
    const refs: DbRowRef[] = []
    for (const [i, { table }] of keyed.entries()) {
      const out = outs[i]!
      if (out.kind === 'refused') return { kind: 'refused', reason: `${out.reason}:${table}` }
      refs.push(...out.keys.map(pk => ({ table, pk })))
    }
    const [ref, ...more] = refs
    if (ref === undefined) return { kind: 'absent' }
    if (more.length > 0) return { kind: 'ambiguous', cause: 'multiple_rows' }
    const schema = graph.tables.get(ref.table)!
    const columns = wholeRowColumns(schema)
    const key = [[singlePkOf(graph, ref.table)!, ref.pk]] as const
    const req = { table: ref.table, key, columns }
    const [found] = await selectWhole(view, [req], signal)
    const [values, ...copies] = found!
    if (values === undefined) return { kind: 'absent' }
    if (copies.length > 0) return { kind: 'ambiguous', cause: 'multiple_rows' }
    const row = observeRow(schema, ref, columns, values, { kind: 'owner_identity_unresolved' })
    return { kind: 'row', plantIndex, row }
  })
}

/** The ONE row any of `pks` keys across `plants` (module doc). */
export async function locateAddressedRow(
  plants: readonly CreatePlant[],
  pks: readonly string[],
  signal: AbortSignal,
): Promise<AddressedRowLocation> {
  const [first, ...rest] = new Set(pks)
  if (first === undefined) return { kind: 'absent' }
  const reads = await Promise.all(
    plants.map(p => readOr(signal, () => addressedIn(p, [first, ...rest], signal))),
  )
  // A database that did not answer may hold the second row: its failure outranks every other answer.
  const failed = reads.find(r => r.kind === 'refused' || r.kind === 'truncated')
  if (failed !== undefined) return failed
  const [only, ...more] = reads.filter(r => r.kind !== 'absent')
  if (only === undefined) return { kind: 'absent' }
  return more.length > 0 ? { kind: 'ambiguous', cause: 'multiple_databases' } : only
}

/**
 * Every row of every one of `plants`, host-side only (module doc). A table declaring no primary key may hold a grant
 * too, its rows keyed by their whole cell tuple (`readTableRows`). No cell carries such a key, so the grant walk
 * (`carriesToken`) reaches a keyless row only through a cell spelling a keyed row's key, and never walks on from it
 * through any other value: a keyless table one of whose rows shares such a value with another row may join it unwalked
 * (`unwalkableKeyless`), so it is named in `omittedTables` (`no_primary_key`) and its rows are left out. A row of a database other than `home` carries that
 * database's index in its table name, so two databases' rows never share one key.
 */
export async function scanGrantRowsOf(
  plants: readonly CreatePlant[],
  home: number,
  signal: AbortSignal,
): Promise<DbRowRead> {
  const scans = await Promise.all(
    plants.map(async p => ({
      at: p.plantIndex,
      graph: p.graph,
      read: await readTableRows(
        p.plant,
        p.graph,
        [...p.graph.tables.keys()],
        'deduplicate',
        signal,
      ),
    })),
  )
  const rows: DbRowObservation[] = []
  const keyless = new Set<string>()
  for (const { at, graph, read } of scans) {
    if (read.kind !== 'complete') return read
    const placed = (table: string): string =>
      at === home ? table : JSON.stringify(['lab_db', at, table])
    for (const [table, schema] of graph.tables)
      if (schema.primaryKey.length === 0) keyless.add(placed(table))
    for (const r of read.rows) rows.push({ ...r, table: placed(r.table) })
  }
  const omitted = unwalkableKeyless(rows, keyless)
  return {
    kind: 'complete',
    rows: rows.filter(r => !omitted.has(r.table)),
    links: [],
    omittedTables: [...omitted]
      .sort(byText)
      .map((table): DbOmittedTable => ({ table, reason: 'no_primary_key' })),
    fkEdges: [],
  }
}

/** `s` lower-cased, its letters and digits alone: an app may join on any case or separator spelling of one value. */
function joinFold(s: string): string {
  let out = ''
  for (const ch of s.toLowerCase())
    if (ch !== ch.toUpperCase() || (ch >= '0' && ch <= '9')) out += ch
  return out
}

function assertNever(value: never): never {
  throw new Error(`Unhandled DbRowValueClass ${JSON.stringify(value)}`)
}

/**
 * Whether a cell of this catalog class can name what a grant joins through: a flag or an instant is no handle (the same
 * classes the kernel's `actorLinked` joins no rows by). An integer stays one: it may be a small serial key, so a flag
 * declared as a plain integer is still taken for a join.
 */
function joinsThrough(c: DbRowValueClass): boolean {
  switch (c) {
    case 'boolean':
    case 'temporal':
      return false
    case 'text':
    case 'signed_int':
    case 'unsigned_int':
    case 'uuid':
    case 'json':
    case 'enum':
    case 'other':
      return true
    default:
      return assertNever(c)
  }
}

/**
 * The `keyless` tables a row of which holds a value (`joinFold`) another row holds too, both in a column that can name
 * an entity (`joinsThrough`), unless the cell spells the key of a keyed table's row: the walk reaches both rows through
 * that row, so that join is walked.
 */
function unwalkableKeyless(
  rows: readonly DbRowObservation[],
  keyless: ReadonlySet<string>,
): Set<string> {
  const keys = new Set(rows.filter(r => !keyless.has(r.table)).map(r => r.pk))
  const texts = (r: DbRowObservation): string[] =>
    r.cells.flatMap(c =>
      c.value.kind === 'text' && joinsThrough(c.valueClass) ? [c.value.spelling] : [],
    )
  const holders = new Map<string, number>()
  for (const r of rows)
    for (const v of new Set(texts(r).map(joinFold))) holders.set(v, (holders.get(v) ?? 0) + 1)
  const out = new Set<string>()
  for (const r of rows) {
    if (!keyless.has(r.table)) continue
    const joins = texts(r)
      .filter(t => !keys.has(t))
      .map(joinFold)
    if (joins.some(v => v !== '' && holders.get(v)! > 1)) out.add(r.table)
  }
  return out
}

/** One declared FK `from` of table `via`, walked from the row it references to the rows of `via` holding it. */
interface Descent {
  readonly via: string
  readonly from: DbKeyedForeignKey
  /** `via`'s other FKs whose parents the custody walk reaches through a `via` row, not only from it. */
  readonly across: readonly DbKeyedForeignKey[]
}

/**
 * The key columns that enter a `via` row as a row of its own: its single key, or a composite key when `via` is the
 * located `table` itself. Another composite-key row (or a keyless one) is only crossed to its parents: no FK the walk
 * follows references it.
 */
function entryKeyOf(graph: DbSchemaGraph, table: string, via: string): readonly string[] {
  const { primaryKey } = graph.tables.get(via)!
  return primaryKey.length === 1 || via === table ? primaryKey : []
}

/**
 * The FK descents that can lead to `table` (the custody walk's edges reversed): a referencing row is entered itself when
 * keyed (`entryKeyOf`), its other parents when it is a membership row (no single key, or a key that is itself an FK), and
 * a row of `table` it references is always a candidate. A descent leading nowhere near `table` is never read.
 */
function descentsTo(graph: DbSchemaGraph, table: string): Map<string, readonly Descent[]> {
  const all = [...graph.tables].flatMap(([via, t]) => {
    const pk = singlePkOf(graph, via)
    const fks = walkableFksOf(graph, t)
    const member = pk === null || fks.some(f => f.key.column === pk)
    return fks.map((from): Descent => {
      const across = fks.filter(f => f !== from && (member || f.refTable === table))
      return { via, from, across }
    })
  })
  const leads = new Set([table])
  const useful = (d: Descent): boolean =>
    (entryKeyOf(graph, table, d.via).length > 0 && leads.has(d.via)) ||
    d.across.some(f => leads.has(f.refTable))
  for (let size = 0; size !== leads.size;) {
    size = leads.size
    for (const d of all) if (useful(d)) leads.add(d.from.refTable)
  }
  const out = new Map<string, Descent[]>()
  for (const d of all.filter(useful))
    out.set(d.from.refTable, [...(out.get(d.from.refTable) ?? []), d])
  return out
}

/** The keys of the rows of `table` the persona `owner` (normalized handle) may live-own (module doc). */
export async function locateOwnedRowKeys(
  plant: DbPlant,
  graph: DbSchemaGraph,
  { table, owner }: { readonly table: string; readonly owner: string },
  ownership: DbSnapshotOwnershipContext,
  signal: AbortSignal,
): Promise<OwnedRowKeys> {
  const descents = descentsTo(graph, table)
  // A table the session may not read could hold the row that leads from an anchor to `table`.
  const hidden = [...descents.keys()].flatMap(t => graph.tables.get(t)!.unreadableReferrers)
  if (hidden.length > 0)
    return { kind: 'refused', reason: `unreadable_tables:${[...new Set(hidden)].sort().join(',')}` }
  const walk = async (view: DbPlant): Promise<OwnedRowKeys> => {
    const live = await resolveLiveRowOwnership(view, ownership.personas, signal, graph)
    const persona = live.personas.find(p => p.handle.trim().toLowerCase() === owner)
    const anchors = persona === undefined ? undefined : live.anchorsOf.get(persona.handle)
    // An owner the live plane cannot identify was never looked for: never the empty answer of one who owns no row.
    if (anchors === undefined) return { kind: 'refused', reason: 'owner_persona_unknown' }
    if (anchors.kind === 'refused') return { kind: 'refused', reason: anchors.refusal.reason }
    const seen = new Set(anchors.own)
    // `own` holds `rowKey`s: `[table, pk]`.
    let level = [...anchors.own].map((k): DbRowRef => {
      const [t, pk] = JSON.parse(k) as [string, string]
      return { table: t, pk }
    })
    const pks = new Set(level.filter(r => r.table === table).map(r => r.pk))
    while (level.length > 0) {
      const steps = level.flatMap(r => (descents.get(r.table) ?? []).map(d => ({ r, d })))
      const reqs = steps.map(({ r, d }) => {
        const entry = entryKeyOf(graph, table, d.via)
        const [first, ...rest] = [...new Set([...entry, ...d.across.map(f => f.key.column)])]
        // A useful descent enters the `via` row by its key or one of its other parents, so a column is always read.
        const columns = [first ?? d.from.key.column, ...rest] as const
        return { table: d.via, key: [[d.from.key.column, r.pk]] as const, columns }
      })
      const found = await selectWhole(view, reqs, signal)
      const next: DbRowRef[] = []
      for (const [i, { d }] of steps.entries())
        for (const values of found[i]!) {
          const { columns } = reqs[i]!
          const cell = (column: string) => values[columns.indexOf(column)] ?? null
          const entered = entryKeyOf(graph, table, d.via).length > 0
          const reached = [
            ...(entered ? [{ table: d.via, pk: readRowKey(graph, d.via, columns, values) }] : []),
            ...d.across.map(f => ({ table: f.refTable, pk: cell(f.key.column) })),
          ]
          for (const ref of reached) {
            if (ref.pk === null) continue
            const row = { table: ref.table, pk: ref.pk }
            if (seen.has(rowKey(row))) continue
            seen.add(rowKey(row))
            if (row.table === table) pks.add(row.pk)
            next.push(row)
          }
        }
      level = next
    }
    return { kind: 'complete', pks: [...pks].sort(byText) }
  }
  return readOr(signal, () => plant.readSnapshot(signal, walk))
}
