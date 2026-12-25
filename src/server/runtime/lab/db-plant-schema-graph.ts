/**
 * The declared schema graph of the lab DB plant port (`db-plant.ts`), built from the raw rows of the dialect's catalog
 * queries: every row is validated and an unexpected shape fails closed (`DbPlantProtocolError`).
 */
import { dialectOf } from './db-plant-dialects.ts'
import { DbPlantProtocolError, type JsonRow, nullableStr, num, str } from './db-plant-reads.ts'
import type {
  DbCellForm,
  DbColumnFill,
  DbColumnSchema,
  DbCompositeForeignKey,
  DbEngine,
  DbSchemaGraph,
  DbRelation,
  DbTableSchema,
  DbValueClass,
} from './db-plant.ts'

function valueClass(row: JsonRow, key: string, what: string): DbValueClass {
  const v = str(row, key, what)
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
      throw new DbPlantProtocolError(`${what}.${key}: ${JSON.stringify(v)} is not a DbValueClass`)
  }
}

function columnFill(row: JsonRow, key: string, what: string): DbColumnFill {
  const v = str(row, key, what)
  switch (v) {
    case 'required':
    case 'nullable':
    case 'engine_filled':
      return v
    default:
      throw new DbPlantProtocolError(`${what}.${key}: ${JSON.stringify(v)} is not a DbColumnFill`)
  }
}

type FkPart = { seq: number; column: string; refTable: string; refColumn: string | null }

interface MutableTable {
  readonly relation: DbRelation
  readonly columns: Map<string, DbColumnSchema>
  readonly pk: { column: string; seq: number }[]
  readonly fks: Map<string, FkPart[]>
  readonly uniques: Map<string, { seq: number; column: string }[]>
  readonly unreadableReferrers: Set<string>
}

/** A 0 / 1 fact only some engines render (absent: the engine has no such notion). */
const flag = (row: JsonRow, key: string, what: string): boolean =>
  row[key] !== undefined && num(row, key, what) === 1

/** Only an engine with schemas renders the `(ns, rel)` pair; elsewhere the graph key is the table's own name. */
function relationOf(r: JsonRow): DbRelation {
  if (r['ns'] === undefined) return { kind: 'plain', schema: null, name: str(r, 't', 'columns') }
  const kind = flag(r, 'part', 'columns') ? 'partitioned' : 'plain'
  return { kind, schema: str(r, 'ns', 'columns'), name: str(r, 'rel', 'columns') }
}

function cellFormOf(engine: DbEngine, r: JsonRow): DbCellForm {
  switch (engine) {
    case 'sqlite':
      return 'by_storage_class'
    case 'postgres':
    case 'mysql':
    case 'mariadb':
      return flag(r, 'bin', 'columns') ? 'bytes_hex' : 'text'
    default:
      return assertNever(engine)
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
function refTableOf(engine: DbEngine, tables: ReadonlyMap<string, unknown>, r: JsonRow): string {
  const name = str(r, 'rt', 'foreignKeys')
  switch (engine) {
    case 'postgres':
      return name
    case 'mysql':
    case 'mariadb':
      // Another database's table never aliases a same-named one of this database.
      return num(r, 'in', 'foreignKeys') === 1
        ? name
        : dialectOf(engine).insertInto({
            kind: 'plain',
            schema: str(r, 'rns', 'foreignKeys'),
            name,
          })
    case 'sqlite':
      return sqliteResolve(tables.keys(), name)
    default:
      return assertNever(engine)
  }
}

export function buildSchemaGraph(
  engine: DbEngine,
  columns: readonly JsonRow[],
  primaryKeys: readonly JsonRow[],
  foreignKeys: readonly JsonRow[],
  uniqueKeys: readonly JsonRow[],
): DbSchemaGraph {
  const tables = new Map<string, MutableTable>()
  // A table one column of which is denied cannot be read whole, so none of it enters the graph.
  const unreadableTables = new Set(
    columns.filter(r => flag(r, 'denied', 'columns')).map(r => str(r, 't', 'columns')),
  )
  for (const r of columns) {
    const name = str(r, 't', 'columns')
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
    table.columns.set(str(r, 'c', 'columns'), {
      declaredType: str(r, 'ty', 'columns'),
      valueClass: valueClass(r, 'cls', 'columns'),
      maxLength: r['len'] === null ? null : num(r, 'len', 'columns'),
      form: cellFormOf(engine, r),
      fill: columnFill(r, 'fill', 'columns'),
    })
  }
  /** The table a constraint row is of; one no column row named is a table the session cannot see into. */
  const holderOf = (r: JsonRow, what: string): MutableTable | null => {
    const name = str(r, 't', what)
    const table = tables.get(name)
    if (table === undefined) unreadableTables.add(name)
    return table ?? null
  }
  for (const r of primaryKeys)
    holderOf(r, 'primaryKeys')?.pk.push({
      column: str(r, 'c', 'primaryKeys'),
      seq: num(r, 'seq', 'primaryKeys'),
    })
  for (const r of foreignKeys) {
    const holder = holderOf(r, 'foreignKeys')
    const refTable = refTableOf(engine, tables, r)
    if (holder === null) {
      tables.get(refTable)?.unreadableReferrers.add(str(r, 't', 'foreignKeys'))
      continue
    }
    const key = str(r, 'k', 'foreignKeys')
    const part: FkPart = {
      seq: num(r, 'seq', 'foreignKeys'),
      column: str(r, 'c', 'foreignKeys'),
      refTable,
      refColumn: nullableStr(r, 'rc', 'foreignKeys'),
    }
    holder.fks.set(key, [...(holder.fks.get(key) ?? []), part])
  }
  for (const r of uniqueKeys) {
    const uniques = holderOf(r, 'uniqueKeys')?.uniques
    if (uniques === undefined) continue
    const key = str(r, 'k', 'uniqueKeys')
    const part = { seq: num(r, 'seq', 'uniqueKeys'), column: str(r, 'c', 'uniqueKeys') }
    uniques.set(key, [...(uniques.get(key) ?? []), part])
  }
  const primaryKeyOf = (t: MutableTable): string[] =>
    [...t.pk].sort((a, b) => a.seq - b.seq).map(p => p.column)
  const graph = new Map<string, DbTableSchema>()
  for (const [name, t] of tables) {
    const declared = [...t.fks.values()].map((parts): DbCompositeForeignKey => {
      const { refTable } = parts[0]!
      const parent = tables.get(refTable)
      const parentPk = parent ? primaryKeyOf(parent) : []
      // sqlite `REFERENCES parent` without columns names the parent's primary key, component by component.
      const implied = parentPk.length === parts.length ? parentPk : []
      const refColumnOf = (spelled: string): string =>
        engine === 'sqlite' && parent ? sqliteResolve(parent.columns.keys(), spelled) : spelled
      const columns = [...parts]
        .sort((a, b) => a.seq - b.seq)
        .map((p, i) => ({
          column: p.column,
          refColumn: p.refColumn === null ? (implied[i] ?? '') : refColumnOf(p.refColumn),
        }))
      return { target: parent ? 'in_graph' : 'outside_graph', refTable, columns }
    })
    graph.set(name, {
      relation: t.relation,
      columns: t.columns,
      primaryKey: primaryKeyOf(t),
      foreignKeys: declared
        .filter(fk => fk.columns.length === 1)
        .map(({ target, refTable, columns: [c] }) => ({
          column: c!.column,
          target,
          refTable,
          refColumn: c!.refColumn,
        })),
      compositeForeignKeys: declared.filter(fk => fk.columns.length > 1),
      uniqueKeys: [...t.uniques.values()].map(parts =>
        [...parts].sort((a, b) => a.seq - b.seq).map(p => p.column),
      ),
      unreadableReferrers: [...t.unreadableReferrers].sort(),
    })
  }
  return { engine, tables: graph, unreadableTables }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled schema graph variant ${JSON.stringify(value)}`)
}
