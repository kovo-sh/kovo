/**
 * The declared schema graph of the lab DB plant port (`db-plant.ts`), built from the rows of the driver's catalog
 * reads (`DbCatalogReads`): every row is validated and an unexpected shape fails closed (`DbPlantProtocolError`).
 */
import { type DbCatalogReads, DRIVERS } from './db-engine/driver.ts'
import {
  DbPlantProtocolError,
  integerOf,
  mapNonEmpty,
  type NonEmpty,
  type StreamQuery,
  type StreamRecord,
  textOf,
} from './db-engine/stream.ts'
import type {
  DbCellForm,
  DbColumnFill,
  DbColumnSchema,
  DbEngine,
  DbForeignKey,
  DbSchemaGraph,
  DbRelation,
  DbTableSchema,
  DbValueClass,
} from './db-plant.ts'

/** The decoded rows of one catalog read. */
type CatalogRow<R extends Exclude<keyof DbCatalogReads, 'sequences'>> =
  DbCatalogReads[R] extends StreamQuery<infer K> ? StreamRecord<K> : never
type ColumnRow = CatalogRow<'columns'>

/** Every row of the four reads a graph is built from. */
export interface DbCatalogRows {
  readonly columns: readonly ColumnRow[]
  readonly primaryKeys: readonly CatalogRow<'primaryKeys'>[]
  readonly foreignKeys: readonly CatalogRow<'foreignKeys'>[]
  readonly uniqueKeys: readonly CatalogRow<'uniqueKeys'>[]
}

/** A small catalog integer (a key position, a declared length), exact as a number. */
function smallIntOf<K extends string>(row: StreamRecord<K>, key: K, what: string): number {
  const v = Number(integerOf(row, key, what))
  if (!Number.isSafeInteger(v))
    throw new DbPlantProtocolError(`${what}.${key}: ${row[key]} is out of range`)
  return v
}

function flagOf<K extends string>(row: StreamRecord<K>, key: K, what: string): boolean {
  const v = textOf(row, key, what)
  if (v !== '0' && v !== '1')
    throw new DbPlantProtocolError(`${what}.${key}: ${JSON.stringify(v)} is not 0 or 1`)
  return v === '1'
}

function valueClass(row: ColumnRow): DbValueClass {
  const v = textOf(row, 'cls', 'columns')
  switch (v) {
    case 'text':
    case 'temporal':
    case 'signed_int':
    case 'unsigned_int':
    case 'uuid':
    case 'json':
    case 'boolean':
    case 'enum':
    case 'other':
      return v
    default:
      throw new DbPlantProtocolError(`columns.cls: ${JSON.stringify(v)} is not a DbValueClass`)
  }
}

function columnFill(row: ColumnRow): DbColumnFill {
  const v = textOf(row, 'fill', 'columns')
  switch (v) {
    case 'required':
    case 'nullable':
    case 'engine_filled':
      return v
    default:
      throw new DbPlantProtocolError(`columns.fill: ${JSON.stringify(v)} is not a DbColumnFill`)
  }
}

type FkPart = { seq: number; column: string; refTable: string; refColumn: string | null }

interface MutableTable {
  readonly relation: DbRelation
  readonly columns: Map<string, DbColumnSchema>
  readonly pk: { column: string; seq: number }[]
  readonly fks: Map<string, NonEmpty<FkPart>>
  readonly uniques: Map<string, { seq: number; column: string }[]>
  readonly unreadableReferrers: Set<string>
}

/** An engine without schemas answers `ns` NULL. */
function relationOf(r: ColumnRow): DbRelation {
  const name = textOf(r, 'rel', 'columns')
  const partitioned = flagOf(r, 'part', 'columns')
  if (!partitioned) return { kind: 'plain', schema: r.ns, name }
  return { kind: 'partitioned', schema: textOf(r, 'ns', 'columns'), name }
}

function cellFormOf(r: ColumnRow): DbCellForm {
  const v = textOf(r, 'form', 'columns')
  switch (v) {
    case 'text':
    case 'bytes_hex':
    case 'single_float':
    case 'by_storage_class':
      return v
    default:
      throw new DbPlantProtocolError(`columns.form: ${JSON.stringify(v)} is not a DbCellForm`)
  }
}

/** SQLite's own identifier comparison: ASCII letters fold, every other character is itself. */
const asciiFold = (name: string): string => {
  let folded = ''
  for (let i = 0; i < name.length; i += 1) {
    const code = name.charCodeAt(i)
    folded += String.fromCharCode(code >= 0x41 && code <= 0x5a ? code + 0x20 : code)
  }
  return folded
}

/** The spelling among `names` of the one identifier the engine takes `name` for; `name` itself when it is none. */
type Resolve = (names: Iterable<string>, name: string) => string

/** SQLite keeps a reference as its DDL spelled it, whatever the case of the declared name it resolves to. */
const sqliteResolve: Resolve = (names, name) => {
  const folded = asciiFold(name)
  for (const declared of names) if (asciiFold(declared) === folded) return declared
  return name
}

/** The graph key of the table a foreign-key row references, or a name no table of the graph has. */
function refTableOf(
  engine: DbEngine,
  tables: ReadonlyMap<string, unknown>,
  r: CatalogRow<'foreignKeys'>,
): string {
  const name = textOf(r, 'rt', 'foreignKeys')
  // Another database's table never aliases a same-named one of this database.
  if (!flagOf(r, 'in', 'foreignKeys'))
    return DRIVERS[engine].sql.insertInto({
      kind: 'plain',
      schema: textOf(r, 'rns', 'foreignKeys'),
      name,
    })
  return engine === 'sqlite' ? sqliteResolve(tables.keys(), name) : name
}

export function buildSchemaGraph(
  engine: DbEngine,
  { columns, primaryKeys, foreignKeys, uniqueKeys }: DbCatalogRows,
): DbSchemaGraph {
  const tables = new Map<string, MutableTable>()
  // A table one column of which is denied cannot be read whole, so none of it enters the graph.
  const unreadableTables = new Set(
    columns.filter(r => flagOf(r, 'denied', 'columns')).map(r => textOf(r, 't', 'columns')),
  )
  for (const r of columns) {
    const name = textOf(r, 't', 'columns')
    if (unreadableTables.has(name)) continue
    let table = tables.get(name)
    if (table === undefined) {
      table = {
        relation: relationOf(r),
        columns: new Map(),
        pk: [],
        fks: new Map(),
        uniques: new Map(),
        unreadableReferrers: new Set(),
      }
      tables.set(name, table)
    }
    table.columns.set(textOf(r, 'c', 'columns'), {
      declaredType: textOf(r, 'ty', 'columns'),
      valueClass: valueClass(r),
      maxLength: r.len === null ? null : smallIntOf(r, 'len', 'columns'),
      form: cellFormOf(r),
      fill: columnFill(r),
      numericScale: r.scale === null ? null : smallIntOf(r, 'scale', 'columns'),
      isFloatingPoint: flagOf(r, 'flt', 'columns'),
      mysqlTinyint1: flagOf(r, 'tiny1', 'columns'),
    })
  }
  /** The table a constraint row is of; one no column row named is a table the session cannot see into. */
  const holderOf = (r: StreamRecord<'t'>, what: string): MutableTable | null => {
    const name = textOf(r, 't', what)
    const table = tables.get(name)
    if (table === undefined) unreadableTables.add(name)
    return table ?? null
  }
  for (const r of primaryKeys)
    holderOf(r, 'primaryKeys')?.pk.push({
      column: textOf(r, 'c', 'primaryKeys'),
      seq: smallIntOf(r, 'seq', 'primaryKeys'),
    })
  for (const r of foreignKeys) {
    const holder = holderOf(r, 'foreignKeys')
    const refTable = refTableOf(engine, tables, r)
    if (holder === null) {
      tables.get(refTable)?.unreadableReferrers.add(textOf(r, 't', 'foreignKeys'))
      continue
    }
    const key = textOf(r, 'k', 'foreignKeys')
    const part: FkPart = {
      seq: smallIntOf(r, 'seq', 'foreignKeys'),
      column: textOf(r, 'c', 'foreignKeys'),
      refTable,
      refColumn: r.rc,
    }
    const known = holder.fks.get(key)
    holder.fks.set(key, known === undefined ? [part] : [...known, part])
  }
  for (const r of uniqueKeys) {
    const uniques = holderOf(r, 'uniqueKeys')?.uniques
    if (uniques === undefined) continue
    const key = textOf(r, 'k', 'uniqueKeys')
    const part = { seq: smallIntOf(r, 'seq', 'uniqueKeys'), column: textOf(r, 'c', 'uniqueKeys') }
    uniques.set(key, [...(uniques.get(key) ?? []), part])
  }
  const primaryKeyOf = (t: MutableTable): string[] =>
    [...t.pk].sort((a, b) => a.seq - b.seq).map(p => p.column)
  const foreignKeyOf = ([first, ...rest]: NonEmpty<FkPart>): DbForeignKey => {
    const { refTable } = first
    const [head, ...tail] = [first, ...rest].sort((a, b) => a.seq - b.seq)
    const parts: NonEmpty<FkPart> = [head!, ...tail]
    const parent = tables.get(refTable)
    const declared = mapNonEmpty(parts, ({ column, refColumn }) => ({ column, refColumn }))
    if (parent === undefined) return { target: 'outside_graph', refTable, columns: declared }
    // sqlite `REFERENCES parent` without columns names the parent's primary key, component by component.
    const parentPk = primaryKeyOf(parent)
    const implied = parentPk.length === parts.length ? parentPk : []
    const refColumns = parts.map((p, i) => {
      if (p.refColumn === null) return implied[i]
      return engine === 'sqlite' ? sqliteResolve(parent.columns.keys(), p.refColumn) : p.refColumn
    })
    if (!refColumns.every(c => c !== undefined))
      return { target: 'key_unresolved', refTable, columns: declared }
    const columns = mapNonEmpty(parts, ({ column }, i) => ({ column, refColumn: refColumns[i]! }))
    return { target: 'in_graph', refTable, columns }
  }
  const graph = new Map<string, DbTableSchema>()
  for (const [name, t] of tables) {
    graph.set(name, {
      relation: t.relation,
      columns: t.columns,
      primaryKey: primaryKeyOf(t),
      foreignKeys: [...t.fks.values()].map(foreignKeyOf),
      uniqueKeys: [...t.uniques.values()].map(parts =>
        [...parts].sort((a, b) => a.seq - b.seq).map(p => p.column),
      ),
      unreadableReferrers: [...t.unreadableReferrers].sort(),
    })
  }
  return { engine, tables: graph, unreadableTables }
}
