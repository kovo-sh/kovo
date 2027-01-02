/**
 * What a lab DB client prints for the one row stream (`db-engine/stream.ts`), scripted: a JSON array per row, each on a
 * line of its own. A scripted server answers the driver's own catalog statements, so a test names only the cells it is
 * about.
 */
import { type DbCatalogReads, DRIVERS } from '../../src/server/runtime/lab/db-engine/driver.ts'
import { decodeStreamQuery } from '../../src/server/runtime/lab/db-engine/stream.ts'
import type { DbCatalogRows } from '../../src/server/runtime/lab/db-plant-schema-graph.ts'
import type { DbEngine } from '../../src/server/runtime/lab/db-plant.ts'

type Cells = Readonly<Record<string, unknown>>

/** Each row's values, in the order the statement selects them. */
export const rowLines = (rows: readonly Cells[]): string =>
  rows.map(row => `${JSON.stringify(Object.values(row))}\n`).join('')

/** The rows of each catalog read, cells left out as an engine without schemas or databases of its own answers them. */
export interface ScriptedCatalog {
  readonly columns?: readonly Cells[]
  readonly primaryKeys?: readonly Cells[]
  readonly foreignKeys?: readonly Cells[]
  readonly uniqueKeys?: readonly Cells[]
}

const READS = ['columns', 'primaryKeys', 'foreignKeys', 'uniqueKeys'] as const
type CatalogRead = (typeof READS)[number]

const implied = (read: CatalogRead, row: Cells): Cells => {
  if (read === 'columns') {
    const untyped = { form: 'text', len: null, scale: null, flt: 0, tiny1: 0 }
    return { ns: null, rel: row['t'], part: 0, denied: 0, ...untyped, ...row }
  }
  return read === 'foreignKeys' ? { in: 1, rns: null, ...row } : row
}

/** `rows` as the client prints them; a cell neither given nor implied is a mistake of the test. */
function linesOf(reads: DbCatalogReads, read: CatalogRead, rows: readonly Cells[]): string {
  const keys: readonly string[] = reads[read].keys
  return rowLines(
    rows.map(given => {
      const row = implied(read, given)
      const odd = [
        ...keys.filter(k => !(k in row)),
        ...Object.keys(row).filter(k => !keys.includes(k)),
      ]
      if (odd.length > 0) throw new Error(`scripted ${read} row: ${odd.join(', ')}`)
      return Object.fromEntries(keys.map(key => [key, row[key]]))
    }),
  )
}

function readsOf(engine: DbEngine): DbCatalogReads {
  const { reads } = DRIVERS[engine].catalog
  return reads.kind === 'any_release' ? reads.reads : reads.readsOf('3.54.0')
}

/** The answer to `sql` when it is one of `engine`'s four schema reads, else null. */
export function catalogAnswer(
  engine: DbEngine,
  sql: string,
  catalog: ScriptedCatalog,
): string | null {
  const reads = readsOf(engine)
  const read = READS.find(name => sql === reads[name].sql)
  return read === undefined ? null : linesOf(reads, read, catalog[read] ?? [])
}

/** `catalog` as `buildSchemaGraph` takes it, through the real decoder. */
export function catalogRows(engine: DbEngine, catalog: ScriptedCatalog): DbCatalogRows {
  const reads = readsOf(engine)
  const text = (read: CatalogRead): string => linesOf(reads, read, catalog[read] ?? [])
  return {
    columns: decodeStreamQuery(reads.columns, text('columns'), 'columns'),
    primaryKeys: decodeStreamQuery(reads.primaryKeys, text('primaryKeys'), 'primaryKeys'),
    foreignKeys: decodeStreamQuery(reads.foreignKeys, text('foreignKeys'), 'foreignKeys'),
    uniqueKeys: decodeStreamQuery(reads.uniqueKeys, text('uniqueKeys'), 'uniqueKeys'),
  }
}

/** The Postgres SQL the plant port emits, for `node:sqlite`; an explicit uuid / json cast keeps its value's bytes. */
export const sqliteOfPostgres = (sql: string): string =>
  sql
    .replace(/convert_from\(decode\('([0-9a-f]*)', 'hex'\), 'UTF8'\)/g, "CAST(X'$1' AS TEXT)")
    .replace(/to_json\(ARRAY\[(.*?)\]::text\[\]\)/gs, 'json_array($1)')
    .replace(/\b(FROM|UPDATE) ONLY /g, '$1 ')
    .replaceAll(' AS UUID)', ' AS BLOB)')
    .replaceAll(' AS JSON)', ' AS BLOB)')
    .replaceAll(' COLLATE "C"', ' COLLATE BINARY')
    .replaceAll('strpos(', 'instr(')
