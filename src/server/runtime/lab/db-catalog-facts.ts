/**
 * What an engine catalog says a value can refer to (`layer: runtime`; reads no table or column name for meaning).
 *   - `projectLinkCatalog`: the `DbLinkCatalogFact` the prove host signs beside a snapshot, over every table the snapshot
 *     holds a row of (bracket rows and frontier alike), every table declaring an FK into one of them, and every table
 *     those reach upward: each table's keys and foreign keys, single and composite, and the columns no key can be read
 *     from;
 *   - `linkIntegrityOf`: whether SQLite's own `foreign_key_check` found the declared FKs to hold (a server engine
 *     enforces them itself);
 *   - `upwardFkEdgesOf`: the catalog's single-column FK edges some tables reach upward (`DbFkEdge`);
 *   - `undeclaredReferenceColumnsOf` / `mayReference` / `mayName`: the columns that may name another table's row with no
 *     FK saying so, whether a cell of one can name any row at all, and whether it names a given key.
 */
import type {
  DbFkEdge,
  DbLinkCatalogFact,
  DbLinkCatalogTable,
  DbRowObservation,
  DbRowValueClass,
} from '../../host-db-snapshot-log.ts'
import type { DbPlant, DbSchemaGraph, DbTableSchema } from './db-plant.ts'

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

function assertNever(value: never): never {
  throw new Error(`Unhandled DbRowValueClass ${JSON.stringify(value)}`)
}

/**
 * Whether a cell of this catalog class can name what a grant joins through: a flag or an instant is no handle (the same
 * classes the kernel's `actorLinked` joins no rows by). An integer stays one: it may be a small serial key, so a flag
 * declared as a plain integer is still taken for a join.
 */
export function joinsThrough(c: DbRowValueClass): boolean {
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

/** `s` lower-cased, its letters and digits alone: an app may join on any case or separator spelling of one value. */
export function joinFold(s: string): string {
  // Joined at the end: a text that grows letter by letter takes many times its room.
  return [...s.toLowerCase()]
    .filter(ch => ch !== ch.toUpperCase() || (ch >= '0' && ch <= '9'))
    .join('')
}

const isAlphanumeric = (ch: string | undefined): boolean =>
  ch !== undefined &&
  (ch !== ch.toUpperCase() || ch !== ch.toLowerCase() || (ch >= '0' && ch <= '9'))

/**
 * Whether `text` may name the row keyed `key`: a decimal key standing as a token of its own (`1` never inside `v1` or
 * `12`), any other key anywhere under `joinFold`. It decides only what the host reads: the kernel re-judges every link
 * by its own matcher, so a loose match here never credits anything.
 */
export function mayName(text: string, key: string): boolean {
  const digits = key !== '' && [...key].every(ch => ch >= '0' && ch <= '9')
  if (!digits) {
    const folded = joinFold(key)
    return folded === '' ? text === key : joinFold(text).includes(folded)
  }
  for (let at = text.indexOf(key); at >= 0; at = text.indexOf(key, at + 1))
    if (!isAlphanumeric(text[at - 1]) && !isAlphanumeric(text[at + key.length])) return true
  return false
}

/** Columns declared fractional (`scale > 0`) or floating point: never an identity. */
const fractionalColumnsOf = (t: DbTableSchema): string[] =>
  [...t.columns]
    .filter(([, c]) => c.isFloatingPoint || (c.numericScale !== null && c.numericScale > 0))
    .map(([name]) => name)
    .sort(byText)

/** The engine fills the whole primary key itself, and no component of it is a reference to another row's key. */
export function pkEngineFilledOf(t: DbTableSchema): boolean {
  const referencing = new Set(t.foreignKeys.flatMap(f => f.columns.map(c => c.column)))
  return (
    t.primaryKey.length > 0 &&
    t.primaryKey.every(c => t.columns.get(c)?.fill === 'engine_filled' && !referencing.has(c))
  )
}

/** The columns of `t`'s own primary, unique and foreign keys. */
const keyColumnsOf = (t: DbTableSchema): string[] => [
  ...t.primaryKey,
  ...t.uniqueKeys.flat(),
  ...t.foreignKeys.flatMap(f => f.columns.map(c => c.column)),
]

/**
 * Whether a cell of `t.column` spelled `value` can name another row. MySQL declares a flag and a small number alike as
 * `tinyint(1)`: one in a key, or a cell of one holding anything but `0` / `1`, is a number (`nonBoolTinyint1Of`). A `0` or
 * `1` in no key says nothing by itself and is read as a flag, whatever the column's other rows hold: only a read of every
 * row (`scanGrantRowsOf`, run for a pre-seeded target) can type it from another row's `7`.
 */
export function mayReference(t: DbTableSchema, column: string, value: string): boolean {
  const c = t.columns.get(column)
  if (c === undefined) return false
  if (joinsThrough(c.valueClass)) return true
  return c.mysqlTinyint1 && ((value !== '0' && value !== '1') || keyColumnsOf(t).includes(column))
}

/**
 * The columns of `t` that may hold another row's key with no FK declared for it. Left out: a flag, an instant or a
 * fraction, a primary key the engine draws itself, and a column whose own single-column FK already says which table it
 * names. A MySQL `tinyint(1)` stays in, since its type alone does not make it a flag: `mayReference` tells its cells apart.
 */
export function undeclaredReferenceColumnsOf(t: DbTableSchema): string[] {
  const declared = t.foreignKeys.flatMap(f => (f.columns.length === 1 ? [f.columns[0].column] : []))
  const ruledOut = new Set([
    ...declared,
    ...fractionalColumnsOf(t),
    ...(pkEngineFilledOf(t) ? t.primaryKey : []),
  ])
  return [...t.columns]
    .filter(([name, c]) => (joinsThrough(c.valueClass) || c.mysqlTinyint1) && !ruledOut.has(name))
    .map(([name]) => name)
}

/** What the engine says of the rows' declared FKs: SQLite's own check, a server that enforces them, or nothing read. */
export type LinkIntegrity =
  | { readonly kind: 'sqlite_checked'; readonly passed: boolean }
  | { readonly kind: 'server_enforced' }
  | { readonly kind: 'unread' }

/**
 * The declared FKs' integrity as the engine reports it. SQLite cannot check a mismatched FK at all: its error counts as
 * not passed (the reader fails closed), except when the read was aborted.
 */
export async function linkIntegrityOf(
  plant: Pick<DbPlant, 'checkForeignKeys'>,
  graph: DbSchemaGraph,
  signal: AbortSignal,
): Promise<LinkIntegrity> {
  if (graph.engine !== 'sqlite') return { kind: 'server_enforced' }
  try {
    const checked = await plant.checkForeignKeys(signal)
    return { kind: 'sqlite_checked', passed: checked.kind === 'probed' && checked.ok }
  } catch (err) {
    if (signal.aborted) throw err
    return { kind: 'sqlite_checked', passed: false }
  }
}

/** The tables a catalog over `held` spans: `held`, every table declaring an FK into one, and all they reach upward. */
function spannedTables(graph: DbSchemaGraph, held: ReadonlySet<string>): string[] {
  const referring = [...graph.tables].flatMap(([table, t]) =>
    t.foreignKeys.some(f => held.has(f.refTable)) ? [table] : [],
  )
  const reached = new Set([...held, ...referring])
  // A `Set` iterates the members added while it is walked: one pass is the whole upward closure (cycles included).
  for (const table of reached)
    for (const fk of graph.tables.get(table)?.foreignKeys ?? [])
      if (graph.tables.has(fk.refTable)) reached.add(fk.refTable)
  return [...reached].sort(byText)
}

/**
 * The MySQL `tinyint(1)` columns of `table` that are no attested flag: one in a primary, unique or foreign key (its own,
 * or another table's FK into it), or one an observed row holds anything but `0` or `1` in.
 */
function nonBoolTinyint1Of(
  graph: DbSchemaGraph,
  table: string,
  t: DbTableSchema,
  rows: readonly DbRowObservation[],
): string[] {
  const inbound = [...graph.tables.values()].flatMap(o =>
    o.foreignKeys.flatMap(f => (f.refTable === table ? f.columns.map(c => c.refColumn) : [])),
  )
  const keyed = new Set<string | null>([...keyColumnsOf(t), ...inbound])
  const notFlags = new Set(
    rows.flatMap(r =>
      r.table !== table
        ? []
        : r.cells.flatMap(({ column, value: v }) =>
            v.kind === 'text' && v.spelling !== '0' && v.spelling !== '1' ? [column] : [],
          ),
    ),
  )
  return [...t.columns]
    .filter(([name, c]) => c.mysqlTinyint1 && (keyed.has(name) || notFlags.has(name)))
    .map(([name]) => name)
    .sort(byText)
}

/**
 * The link catalog of a snapshot holding `rows` (module doc). An FK whose declaration names no parent column the catalog
 * could resolve keeps its columns with fewer `refColumns`: a reader pairing them position by position finds none.
 */
export function projectLinkCatalog(
  graph: DbSchemaGraph,
  rows: readonly DbRowObservation[],
  integrity: LinkIntegrity,
): DbLinkCatalogFact {
  const mysql = graph.engine === 'mysql' || graph.engine === 'mariadb'
  const tables = spannedTables(graph, new Set(rows.map(r => r.table))).map(
    (table): DbLinkCatalogTable => {
      const t = graph.tables.get(table)
      if (t === undefined) throw new Error(`link catalog: ${table} is no table of the schema graph`)
      return {
        table,
        primaryKey: t.primaryKey,
        pkEngineFilled: pkEngineFilledOf(t),
        foreignKeys: t.foreignKeys.map(f => ({
          columns: f.columns.map(c => c.column),
          refTable: f.refTable,
          refColumns: f.columns.flatMap(c => c.refColumn ?? []),
        })),
        fractionalOrFloatColumns: fractionalColumnsOf(t),
        ...(mysql ? { nonBoolTinyint1Columns: nonBoolTinyint1Of(graph, table, t, rows) } : {}),
      }
    },
  )
  return integrity.kind === 'sqlite_checked'
    ? { tables, sqliteFkCheckPassed: integrity.passed }
    : { tables }
}

/**
 * The declared FK edges `tables` reach upward in `catalog`, sorted and distinct: single-column FKs naming the single
 * primary key of their parent. A composite FK is never flattened into one (its other components would go unsigned); it
 * stands whole in the catalog itself.
 */
export function upwardFkEdgesOf(catalog: DbLinkCatalogFact, tables: readonly string[]): DbFkEdge[] {
  const byTable = new Map(catalog.tables.map(t => [t.table, t] as const))
  const edges = new Map<string, DbFkEdge>()
  const reached = new Set(tables)
  for (const table of reached)
    for (const { columns, refTable, refColumns } of byTable.get(table)?.foreignKeys ?? []) {
      const [column, ...more] = columns
      const parentKey = byTable.get(refTable)?.primaryKey ?? []
      if (column === undefined || more.length > 0) continue
      if (parentKey.length !== 1 || refColumns[0] !== parentKey[0]) continue
      edges.set(JSON.stringify([table, column, refTable]), { table, column, refTable })
      reached.add(refTable)
    }
  return [...edges.entries()].sort(([a], [b]) => byText(a, b)).map(([, e]) => e)
}
