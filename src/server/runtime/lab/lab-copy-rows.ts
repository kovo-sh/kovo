/**
 * The databases of one copy of an installed lab (`layer: runtime`), read from the rows the lab copy gate answers with
 * (`src/domain/lab-copies.ts`). The server has no way into a copy's containers, so it runs no statement there: a `DbPlant`
 * over the answered rows takes the place of a database client, and every reader above it stays the same.
 *
 * One answer holds every row of one moment, so it is what a read-only transaction would show. Every call of the port asks
 * the gate again and is served from that one answer, with the databases there are at that moment. Nothing here can write.
 *
 * The rows stay on the disk (`lab-copy-spool.ts`). A question goes once over the rows of its tables and keeps those it asked
 * for, however many the copy has. Only {@link DbPlant.scanRows} keeps them all, since its callers ask for them all: it
 * refuses when they would not fit beside what this process holds already.
 */
import { createHash } from 'node:crypto'
import { getHeapStatistics } from 'node:v8'
import type { LabCopyDatabase } from '../../../domain/lab-copies.ts'
import type { DbRowObservation } from '../../host-db-snapshot-log.ts'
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
import type { CopiedDatabase, CopiedRow, CopiedTable } from './lab-copy-spool.ts'
import { readRowKey } from './lab-db-row-frontier.ts'
import { observeRow } from './lab-db-row-ownership.ts'

/** Every row of every database of one copy, as the gate read them at one moment. */
export interface LabCopyReading {
  readonly databases: readonly CopiedDatabase[]
  /** False: the server shows its login only a part. */
  readonly everyDatabase: boolean
  /** Gives the room of the rows back. */
  close(): Promise<void>
}
/** Has the gate read a copy now. */
export type ReadLabCopy = (signal: AbortSignal) => Promise<LabCopyReading>

/** What one question wants of one table: `columns` of the rows that `holds` says yes to. */
interface Ask {
  readonly table: string
  /** Besides `columns`, those `holds` looks at. */
  readonly named: readonly string[]
  readonly columns: readonly string[]
  readonly wants:
    | { readonly kind: 'key'; readonly values: readonly string[] }
    | {
        readonly kind: 'match'
        readonly match: DbRowMatch['match']
        readonly values: readonly string[]
      }
}
type Refusal = Extract<DbRowSelectOutcome, { readonly kind: 'refused' }>
type KeyRefusal = Extract<DbKeyLookupOutcome, { readonly kind: 'refused' }>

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

const NO_CATALOG = { columns: [], primaryKeys: [], foreignKeys: [], uniqueKeys: [] } as const

const tupleOf = (values: readonly (string | null)[]): string => JSON.stringify(values)
/** A tuple in the room of a digest. */
const marked = (values: readonly (string | null)[]): string =>
  createHash('sha256').update(tupleOf(values)).digest().toString('latin1', 0, 16)

/** The reads of a `DbPlant` over the rows of one answer. */
function plantOver(db: CopiedDatabase): LabCopyPlant {
  // The gate hands on what its readers decoded; every cell is validated here again.
  const graph: DbSchemaGraph = buildSchemaGraph(db.engine, db.catalog as DbCatalogRows)

  /** `graph.tables` names the declared shape, the answer the rows: one without the other is no whole read. */
  const tableOf = (name: string) => {
    const table = db.tables.find(one => one.name === name)
    if (table === undefined) throw new DbPlantProtocolError(`copy rows: no rows of table ${name}`)
    const at = new Map(table.columns.map((column, i) => [column, i]))
    /** Where `columns` are in a row. */
    const places = (columns: readonly string[]): number[] =>
      columns.map(column => {
        const place = at.get(column)
        if (place === undefined)
          throw new DbPlantProtocolError(`copy rows: a row of ${name} has no ${column}`)
        return place
      })
    return { table, places }
  }
  const pick = (row: CopiedRow, places: readonly number[]): (string | null)[] =>
    places.map(at => row[at] ?? null)

  /** What is wrong with a question, before a row is read. */
  const refusalOf = ({ table, named, columns }: Ask): Refusal | null => {
    const schema = graph.tables.get(table)
    if (schema === undefined) return { kind: 'refused', reason: 'table_unknown' }
    return [...named, ...columns].every(c => schema.columns.has(c))
      ? null
      : { kind: 'refused', reason: 'column_unknown' }
  }

  /** The answers to `asks`, each in the order of the rows: one pass over each table that any of them names. */
  const answers = async (
    asks: readonly Ask[],
    signal: AbortSignal,
  ): Promise<DbRowSelectOutcome[]> => {
    const refusals = asks.map(refusalOf)
    const found = asks.map((): (string | null)[][] => [])
    const good = [...asks.keys()].filter(at => refusals[at] === null)
    const byTable = Map.groupBy(good, at => asks[at]!.table)
    for (const [name, ofTable] of byTable) {
      const { table, places } = tableOf(name)
      const wanted = ofTable.map(at => places(asks[at]!.columns))
      const take = (one: number, row: CopiedRow): void =>
        void found[ofTable[one]!]!.push(pick(row, wanted[one]!))
      /** By the columns of a key: the questions for each spelling of it. */
      const keyed = new Map<string, { at: number[]; asked: Map<string, number[]> }>()
      const matching: ((row: CopiedRow) => void)[] = []
      for (const [one, at] of ofTable.entries()) {
        const { named, wants } = asks[at]!
        const within = places(named)
        if (wants.kind === 'key') {
          const key = keyed.get(within.join()) ?? { at: within, asked: new Map<string, number[]>() }
          keyed.set(within.join(), key)
          const spelled = tupleOf(wants.values)
          key.asked.set(spelled, [...(key.asked.get(spelled) ?? []), one])
          continue
        }
        const { match, values } = wants
        const exactly = new Set(values)
        const meets = (cell: string | null | undefined): boolean =>
          typeof cell === 'string' &&
          (match === 'exact' ? exactly.has(cell) : values.some(value => cell.includes(value)))
        matching.push(row => void (within.some(place => meets(row[place])) && take(one, row)))
      }
      for await (const rows of table.rows(signal))
        for (const row of rows) {
          for (const { at, asked } of keyed.values())
            for (const one of asked.get(tupleOf(pick(row, at))) ?? []) take(one, row)
          for (const look of matching) look(row)
        }
    }
    return asks.map((_, at) => refusals[at] ?? { kind: 'rows', rows: found[at]! })
  }

  const keysOf = async (
    match: DbRowMatch['match'],
    lookups: readonly DbKeyLookup[],
    signal: AbortSignal,
  ): Promise<DbKeyLookupOutcome[]> => {
    const asks = lookups.map(({ table, columns, values }): Ask | KeyRefusal => {
      const ask: Ask = {
        table,
        named: columns,
        columns: [],
        wants: { kind: 'match', match, values },
      }
      const pk = singlePkOf(graph, table)
      const no = refusalOf(ask)
      if (no !== null) return no
      return pk === null
        ? { kind: 'refused', reason: 'no_single_primary_key' }
        : { ...ask, columns: [pk] }
    })
    const asked = asks.filter((ask): ask is Ask => !('kind' in ask))
    const outs = await answers(asked, signal)
    return asks.map((ask): DbKeyLookupOutcome => {
      if ('kind' in ask) return ask
      const out = outs[asked.indexOf(ask)]!
      if (out.kind === 'refused') return out
      const keys = out.rows.map(([key]) => {
        if (key === null || key === undefined)
          throw new DbPlantProtocolError(
            `copy rows: a matched row of ${ask.table} has a NULL primary key`,
          )
        return key
      })
      return { kind: 'keys', keys: [...new Set(keys)] }
    })
  }

  /** SQLite's `foreign_key_check` over the answered rows; a key it could not check rejects, as SQLite's does. */
  const foreignKeysHeld = async (signal: AbortSignal): Promise<DbForeignKeyIntegrity> => {
    if (graph.engine !== 'sqlite') return { kind: 'server_checked' }
    const violations: { readonly table: string; readonly refTable: string }[] = []
    for (const [name, { foreignKeys }] of graph.tables)
      for (const fk of foreignKeys) {
        if (fk.target !== 'in_graph')
          throw new DbPlantProtocolError(`copy rows: a foreign key of ${name} names no known key`)
        const [child, parent] = [tableOf(name), tableOf(fk.refTable)]
        const [from, to] = [
          child.places(fk.columns.map(c => c.column)),
          parent.places(fk.columns.map(c => c.refColumn)),
        ]
        const known = new Set<string>()
        for await (const rows of parent.table.rows(signal))
          for (const row of rows) known.add(marked(pick(row, to)))
        let dangling = false
        for await (const rows of child.table.rows(signal)) {
          dangling = rows.some(row => {
            const held = pick(row, from)
            return !held.includes(null) && !known.has(marked(held))
          })
          if (dangling) break
        }
        if (dangling) violations.push({ table: name, refTable: fk.refTable })
      }
    const [first, ...rest] = violations
    if (first === undefined) return { kind: 'probed', ok: true }
    return { kind: 'probed', ok: false, violations: [first, ...rest] }
  }

  const everyRowOf = async (
    name: string,
    columns: readonly string[],
    signal: AbortSignal,
  ): Promise<DbRowSelectOutcome> => {
    const no = refusalOf({ table: name, named: [], columns, wants: { kind: 'key', values: [] } })
    if (no !== null) return no
    const { table, places } = tableOf(name)
    const at = places(columns)
    const out: (string | null)[][] = []
    for await (const rows of table.rows(signal)) for (const row of rows) out.push(pick(row, at))
    return { kind: 'rows', rows: out }
  }

  const view: DbPlant = {
    ...UNANSWERED,
    labProvenance: 'sandbox-lab',
    introspect: async () => graph,
    checkForeignKeys: foreignKeysHeld,
    readback: async ({ table, pk: key, column }, signal) => {
      const pk = singlePkOf(graph, table)
      if (pk === null) return { kind: 'row_absent' }
      const ask: Ask = {
        table,
        named: [pk],
        columns: [column],
        wants: { kind: 'key', values: [key] },
      }
      const [out] = await answers([ask], signal)
      const value = out?.kind === 'rows' && out.rows.length === 1 ? out.rows[0]?.[0] : undefined
      return value === undefined ? { kind: 'row_absent' } : { kind: 'value', value }
    },
    lookupKeys: (reqs, signal) => keysOf('exact', reqs, signal),
    lookupContainingKeys: (reqs, signal) => keysOf('contains', reqs, signal),
    selectRows: (reqs, signal) =>
      answers(
        reqs.map(({ table, key, columns }): Ask => {
          const values = key.map(([, value]) => value)
          return { table, named: key.map(([c]) => c), columns, wants: { kind: 'key', values } }
        }),
        signal,
      ),
    selectMatching: (reqs, signal) =>
      answers(
        reqs.map(({ table, match, within, values, columns }): Ask => ({
          ...{ table, named: within, columns },
          wants: { kind: 'match', match, values },
        })),
        signal,
      ),
    scanRows: async (reqs, signal) => {
      const asked = new Set(reqs.map(({ table }) => table))
      demandRoom(db.tables.filter(({ name }) => asked.has(name)))
      const out: DbRowSelectOutcome[] = []
      for (const { table, columns } of reqs) out.push(await everyRowOf(table, columns, signal))
      return out
    },
    readSnapshot: (_signal, body) => body(view),
  }

  async function* observed(signal: AbortSignal): AsyncGenerator<DbRowObservation> {
    for (const [name, schema] of graph.tables) {
      const columns = [...schema.columns.keys()].sort()
      if (columns.length === 0) continue
      const { table, places } = tableOf(name)
      const at = places(columns)
      for await (const rows of table.rows(signal))
        for (const row of rows) {
          const values = pick(row, at)
          const pk = readRowKey(graph, name, columns, values)
          if (pk === null) throw new DbPlantProtocolError(`copy rows: a row of ${name} has no key`)
          const custody = { kind: 'owner_identity_unresolved' } as const
          yield observeRow(schema, { table: name, pk }, columns, values, custody)
        }
    }
  }
  return { plant: view, graph, observed }
}

/**
 * What a cell takes at the most while the kernel looks at every row, beside its text, and how often its text is there then. Measured
 * over a million rows of two cells (1,930 MiB) and over 100,000 rows of 1 KB (373 MiB).
 */
const [CELL_ROOM_BYTES, TEXTS_HELD] = [700, 3] as const

/**
 * Refuses to hold every row of `tables` when this process has too little memory left for what is made of them. A server that runs
 * out of its memory ends with every scan it has; a read that is refused leaves one proof unjudged.
 */
function demandRoom(tables: readonly CopiedTable[]): void {
  const needed = tables.reduce(
    (sum, { count, columns, bytes }) =>
      sum + count * columns.length * CELL_ROOM_BYTES + bytes * TEXTS_HELD,
    0,
  )
  const { heap_size_limit: limit, used_heap_size: used } = getHeapStatistics()
  if (needed > Math.min(limit - used, process.availableMemory()))
    throw new Error('the rows of this copy do not fit in the memory of the server')
}

/** One database of a copy as its readers know it, at the moment of one answer. */
export interface LabCopyPlant {
  readonly plant: DbPlant
  readonly graph: DbSchemaGraph
  /** Every row of it as a whole read observes it (`readTableRows` of `db-row-snapshot.ts`), one at a time and in any order. */
  readonly observed: (signal: AbortSignal) => AsyncIterable<DbRowObservation>
}

/**
 * The databases a copy has now, at each reading. A database keeps its place for as long as the copy lives: one that comes
 * later (an app may keep a file for each customer) goes behind the others, and the place of one that is gone holds no table.
 */
export function labCopyPlants(
  read: ReadLabCopy,
): (
  signal: AbortSignal,
) => Promise<Omit<LabCopyReading, 'databases'> & { readonly plants: readonly LabCopyPlant[] }> {
  const seen = new Map<string, LabCopyDatabase['engine']>()
  return async signal => {
    const { databases, everyDatabase, close } = await read(signal)
    const now = new Map(databases.map(db => [db.name, db]))
    for (const { name, engine } of databases) seen.set(name, engine)
    const plants = [...seen].map(([name, engine]) =>
      plantOver(now.get(name) ?? { engine, name, catalog: NO_CATALOG, tables: [], unreadable: [] }),
    )
    return { plants, everyDatabase, close }
  }
}
