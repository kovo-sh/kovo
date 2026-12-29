/**
 * The databases of one copy of an installed lab (`layer: runtime`), read from the rows the lab copy gate answers with
 * (`src/domain/lab-copies.ts`). The server has no way into a copy's containers, so it runs no statement there: a `DbPlant`
 * over the answered rows takes the place of a database client, and every reader above it stays the same.
 *
 * One answer holds every row of one moment, so it is what a read-only transaction would show. Every call of the port asks
 * the gate again, and `readSnapshot` serves all of its reads from the one answer it asked for. Nothing here can write.
 */
import type { LabCopyAnswer, LabCopyDatabase } from '../../../domain/lab-copies.ts'
import { DbPlantProtocolError } from './db-engine/stream.ts'
import type {
  DbForeignKeyIntegrity,
  DbKeyLookup,
  DbKeyLookupOutcome,
  DbPlant,
  DbRowMatch,
  DbRowSelectOutcome,
  DbSchemaGraph,
} from './db-plant.ts'
import { singlePkOf } from './db-plant-reads.ts'
import { buildSchemaGraph } from './db-plant-schema-graph.ts'
import type { DbCatalogRows } from './db-plant-schema-graph.ts'

/** Every row of every database of one copy, as the gate reads them now. */
export type ReadLabCopy = (
  signal: AbortSignal,
) => Promise<Pick<Extract<LabCopyAnswer, { readonly kind: 'rows' }>, 'databases' | 'everyDatabase'>>

type Row = readonly (string | null)[]
type Cell = (row: Row, column: string) => string | null

/** `graph.tables` names the declared shape, the answer the rows: one without the other is no whole read. */
function tableOf(db: LabCopyDatabase, name: string): { rows: readonly Row[]; cell: Cell } {
  const table = db.tables.find(one => one.name === name)
  if (table === undefined) throw new DbPlantProtocolError(`copy rows: no rows of table ${name}`)
  const at = new Map(table.columns.map((column, i) => [column, i]))
  const cell: Cell = (row, column) => {
    const value = row[at.get(column) ?? -1]
    if (value === undefined)
      throw new DbPlantProtocolError(`copy rows: a row of ${name} has no ${column}`)
    return value
  }
  return { rows: table.rows, cell }
}

const refused = (reason: string): never => {
  throw new Error(`the rows of a lab copy are only read: ${reason}`)
}
const refusing = (what: string) => async (): Promise<never> => refused(what)

/** What a copy's rows cannot answer: writes, and the engine's own forms no row carries. */
const UNANSWERED = {
  catalogState: refusing('no catalog state'),
  plant: refusing('no plant'),
  insertOwned: refusing('no insert'),
  scanDigestRows: refusing('no digest form'),
  raiseSequenceFloors: refusing('no counter'),
  deletePlantedRows: refusing('no delete'),
} satisfies Partial<DbPlant>

/** The reads of a `DbPlant` over the rows of one answer. */
function plantOver(db: LabCopyDatabase): DbPlant {
  // The gate hands on what its readers decoded; every cell is validated here again.
  const graph: DbSchemaGraph = buildSchemaGraph(db.engine, db.catalog as DbCatalogRows)

  const selected = (
    table: string,
    named: readonly string[],
    columns: readonly string[],
    holds: (row: Row, cell: Cell) => boolean,
  ): DbRowSelectOutcome => {
    const schema = graph.tables.get(table)
    if (schema === undefined) return { kind: 'refused', reason: 'table_unknown' }
    if (![...named, ...columns].every(c => schema.columns.has(c)))
      return { kind: 'refused', reason: 'column_unknown' }
    const { rows, cell } = tableOf(db, table)
    const held = rows.filter(row => holds(row, cell))
    return { kind: 'rows', rows: held.map(row => columns.map(c => cell(row, c))) }
  }

  const matches = (
    match: DbRowMatch['match'],
    within: readonly string[],
    values: readonly string[],
  ) => {
    const one = (value: string | null): boolean =>
      value !== null &&
      (match === 'exact' ? values.includes(value) : values.some(v => value.includes(v)))
    return (row: Row, cell: Cell): boolean => within.some(column => one(cell(row, column)))
  }

  const keysOf = (
    match: DbRowMatch['match'],
    { table, columns, values }: DbKeyLookup,
  ): DbKeyLookupOutcome => {
    const schema = graph.tables.get(table)
    if (schema === undefined) return { kind: 'refused', reason: 'table_unknown' }
    if (!columns.every(c => schema.columns.has(c)))
      return { kind: 'refused', reason: 'column_unknown' }
    const pk = singlePkOf(graph, table)
    if (pk === null) return { kind: 'refused', reason: 'no_single_primary_key' }
    const out = selected(table, columns, [pk], matches(match, columns, values))
    if (out.kind === 'refused') return out
    const keys = out.rows.map(([key]) => {
      if (key === null || key === undefined)
        throw new DbPlantProtocolError(
          `copy rows: a matched row of ${table} has a NULL primary key`,
        )
      return key
    })
    return { kind: 'keys', keys: [...new Set(keys)] }
  }

  /** SQLite's `foreign_key_check` over the answered rows; a key it could not check rejects, as SQLite's does. */
  const foreignKeysHeld = (): DbForeignKeyIntegrity => {
    if (graph.engine !== 'sqlite') return { kind: 'server_checked' }
    const violations = [...graph.tables].flatMap(([table, { foreignKeys }]) => {
      const { rows, cell } = tableOf(db, table)
      return foreignKeys.flatMap(fk => {
        if (fk.target !== 'in_graph')
          throw new DbPlantProtocolError(`copy rows: a foreign key of ${table} names no known key`)
        const parent = tableOf(db, fk.refTable)
        const known = new Set(
          parent.rows.map(r => JSON.stringify(fk.columns.map(c => parent.cell(r, c.refColumn)))),
        )
        const dangling = rows.some(row => {
          const held = fk.columns.map(c => cell(row, c.column))
          return !held.includes(null) && !known.has(JSON.stringify(held))
        })
        return dangling ? [{ table, refTable: fk.refTable }] : []
      })
    })
    const [first, ...rest] = violations
    if (first === undefined) return { kind: 'probed', ok: true }
    return { kind: 'probed', ok: false, violations: [first, ...rest] }
  }

  const view: DbPlant = {
    ...UNANSWERED,
    labProvenance: 'sandbox-lab',
    introspect: async () => graph,
    checkForeignKeys: async () => foreignKeysHeld(),
    readback: async ({ table, pk: key, column }) => {
      const pk = singlePkOf(graph, table)
      if (pk === null) return { kind: 'row_absent' }
      const out = selected(table, [pk], [column], (row, cell) => cell(row, pk) === key)
      const value = out.kind === 'rows' && out.rows.length === 1 ? out.rows[0]?.[0] : undefined
      return value === undefined ? { kind: 'row_absent' } : { kind: 'value', value }
    },
    lookupKeys: async reqs => reqs.map(req => keysOf('exact', req)),
    lookupContainingKeys: async reqs => reqs.map(req => keysOf('contains', req)),
    selectRows: async reqs =>
      reqs.map(({ table, key, columns }) => {
        const named = key.map(([column]) => column)
        return selected(table, named, columns, (row, cell) =>
          key.every(([column, value]) => cell(row, column) === value),
        )
      }),
    selectMatching: async reqs =>
      reqs.map(({ table, match, within, values, columns }) =>
        selected(table, within, columns, matches(match, within, values)),
      ),
    scanRows: async reqs =>
      reqs.map(({ table, columns }) => selected(table, [], columns, () => true)),
    readSnapshot: (_signal, body) => body(view),
  }
  return view
}

/** One database of a copy as its readers know it. */
export interface LabCopyPlant {
  readonly plant: DbPlant
  readonly graph: DbSchemaGraph
}

/** The databases a copy has now. Each one's plant asks for its rows again at every call. */
export async function labCopyPlants(
  read: ReadLabCopy,
  signal: AbortSignal,
): Promise<{ readonly plants: readonly LabCopyPlant[]; readonly everyDatabase: boolean }> {
  const { databases: found, everyDatabase } = await read(signal)
  const plants = await Promise.all(
    found.map(async ({ name }) => {
      const now = async (s: AbortSignal): Promise<DbPlant> => {
        const db = (await read(s)).databases.find(one => one.name === name)
        if (db === undefined) throw new DbPlantProtocolError(`copy rows: no database ${name}`)
        return plantOver(db)
      }
      const plant: DbPlant = {
        ...UNANSWERED,
        labProvenance: 'sandbox-lab',
        introspect: async s => (await now(s)).introspect(s),
        checkForeignKeys: async s => (await now(s)).checkForeignKeys(s),
        readback: async (cell, s) => (await now(s)).readback(cell, s),
        lookupKeys: async (reqs, s) => (await now(s)).lookupKeys(reqs, s),
        lookupContainingKeys: async (reqs, s) => (await now(s)).lookupContainingKeys(reqs, s),
        selectRows: async (reqs, s) => (await now(s)).selectRows(reqs, s),
        selectMatching: async (reqs, s) => (await now(s)).selectMatching(reqs, s),
        scanRows: async (reqs, s) => (await now(s)).scanRows(reqs, s),
        readSnapshot: async (s, body) => body(await now(s)),
      }
      const db = found.find(one => one.name === name)!
      return { plant, graph: await plantOver(db).introspect(signal) }
    }),
  )
  return { plants, everyDatabase }
}
