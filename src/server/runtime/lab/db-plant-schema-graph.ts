/**
 * The declared schema graph of the lab DB plant port (`db-plant.ts`), built from the raw rows of the dialect's catalog
 * queries: every row is validated and an unexpected shape fails closed (`DbPlantProtocolError`).
 */
import { DbPlantProtocolError, type JsonRow, nullableStr, num, str } from './db-plant-reads.ts'
import type {
  DbColumnFill,
  DbColumnSchema,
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

interface MutableTable {
  relation: DbRelation
  readonly columns: Map<string, DbColumnSchema>
  readonly pk: { column: string; seq: number }[]
  readonly fks: Map<
    string,
    { seq: number; column: string; refTable: string; refColumn: string | null }[]
  >
  readonly uniques: Map<string, { seq: number; column: string }[]>
}

export function buildSchemaGraph(
  engine: DbEngine,
  columns: readonly JsonRow[],
  primaryKeys: readonly JsonRow[],
  foreignKeys: readonly JsonRow[],
  uniqueKeys: readonly JsonRow[],
): DbSchemaGraph {
  const tables = new Map<string, MutableTable>()
  const tableOf = (name: string): MutableTable => {
    const existing = tables.get(name)
    if (existing) return existing
    const created: MutableTable = {
      relation: { schema: null, name },
      columns: new Map(),
      pk: [],
      fks: new Map(),
      uniques: new Map(),
    }
    tables.set(name, created)
    return created
  }
  for (const r of columns) {
    const len = r['len'] === null ? null : num(r, 'len', 'columns')
    const table = tableOf(str(r, 't', 'columns'))
    // Only an engine with schemas renders the pair; elsewhere the graph key is the table's own name.
    if (r['ns'] !== undefined)
      table.relation = { schema: str(r, 'ns', 'columns'), name: str(r, 'rel', 'columns') }
    table.columns.set(str(r, 'c', 'columns'), {
      declaredType: str(r, 'ty', 'columns'),
      valueClass: valueClass(r, 'cls', 'columns'),
      maxLength: len,
      // SQLite renders none: its text form reads each cell's own storage class.
      binary: r['bin'] !== undefined && num(r, 'bin', 'columns') === 1,
      fill: columnFill(r, 'fill', 'columns'),
    })
  }
  for (const r of primaryKeys)
    tableOf(str(r, 't', 'primaryKeys')).pk.push({
      column: str(r, 'c', 'primaryKeys'),
      seq: num(r, 'seq', 'primaryKeys'),
    })
  for (const r of foreignKeys) {
    const fks = tableOf(str(r, 't', 'foreignKeys')).fks
    const key = str(r, 'k', 'foreignKeys')
    fks.set(key, [
      ...(fks.get(key) ?? []),
      {
        seq: num(r, 'seq', 'foreignKeys'),
        column: str(r, 'c', 'foreignKeys'),
        refTable: str(r, 'rt', 'foreignKeys'),
        refColumn: nullableStr(r, 'rc', 'foreignKeys'),
      },
    ])
  }
  for (const r of uniqueKeys) {
    const uniques = tableOf(str(r, 't', 'uniqueKeys')).uniques
    const key = str(r, 'k', 'uniqueKeys')
    const part = { seq: num(r, 'seq', 'uniqueKeys'), column: str(r, 'c', 'uniqueKeys') }
    uniques.set(key, [...(uniques.get(key) ?? []), part])
  }
  const primaryKeyOf = (t: MutableTable): string[] =>
    [...t.pk].sort((a, b) => a.seq - b.seq).map(p => p.column)
  const graph = new Map<string, DbTableSchema>()
  for (const [name, t] of tables) {
    const declared = [...t.fks.values()].map(parts => {
      const { refTable } = parts[0]!
      const parent = tables.get(refTable)
      const parentPk = parent ? primaryKeyOf(parent) : []
      // sqlite `REFERENCES parent` without columns names the parent's primary key, component by component.
      const implied = parentPk.length === parts.length ? parentPk : []
      const columns = [...parts]
        .sort((a, b) => a.seq - b.seq)
        .map((p, i) => ({ column: p.column, refColumn: p.refColumn ?? implied[i] ?? '' }))
      return { refTable, columns }
    })
    graph.set(name, {
      relation: t.relation,
      columns: t.columns,
      primaryKey: primaryKeyOf(t),
      foreignKeys: declared
        .filter(fk => fk.columns.length === 1)
        .map(({ refTable, columns: [c] }) => ({
          column: c!.column,
          refTable,
          refColumn: c!.refColumn,
        })),
      compositeForeignKeys: declared.filter(fk => fk.columns.length > 1),
      uniqueKeys: [...t.uniques.values()].map(parts =>
        [...parts].sort((a, b) => a.seq - b.seq).map(p => p.column),
      ),
    })
  }
  return { engine, tables: graph }
}
