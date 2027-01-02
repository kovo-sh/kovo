/** SQLite's driver (`driver.ts`), over the table-valued pragmas and the client ladder of `db-plant-sqlite-client.ts`. */
import type { DbCellForm, DbConnection, DbPlantExecutor, DbSchemaGraph } from '../db-plant.ts'
import {
  sqliteClientArgv,
  sqliteScriptFrame,
  sqliteSessionArgv,
} from '../db-plant-sqlite-client.ts'
import { describeSqliteClientResolution, resolveSqliteClient } from '../lab-db-discovery.ts'
import type {
  DbCatalogReads,
  DbClientMode,
  DbEngineDriver,
  DbEngineSql,
  DbSequenceCatalog,
  ResolvedClient,
  SqlOperand,
} from './driver.ts'
import {
  anyTuple,
  assertNever,
  DbPlantProtocolError,
  decodeStreamQuery,
  doubleQuoted,
  integerOf,
  qualifiedName,
  statementFrame,
  streamQuery,
  textOf,
  utf8Hex,
} from './stream.ts'

const operand = (sql: string, form: DbCellForm): SqlOperand => ({ sql, form }) as SqlOperand

const literal = (value: string): string => `CAST(X'${utf8Hex(value)}' AS TEXT)`

/**
 * A cell's text form by its own storage class (a column of any declared type stores a BLOB): a BLOB is its lowercase
 * hex, since `CAST(... AS TEXT)` of raw bytes is cut at a NUL and is no valid UTF-8.
 */
const asText = ({ sql: c }: SqlOperand): string =>
  `CASE WHEN typeof(${c}) = 'blob' THEN lower(hex(${c})) ELSE CAST(${c} AS TEXT) END`

/**
 * A cell under its own storage class, losslessly: a TEXT / BLOB as the hex of its bytes (a NUL or invalid UTF-8 kept), a
 * number as the literal that reads back equal (`CAST(... AS TEXT)` rounds a REAL). So `X'00FF'` is never `'00ff'`, nor
 * the integer `1` the text `'1'`.
 */
const digestCell = ({ sql: c }: SqlOperand): string =>
  `CASE typeof(${c}) WHEN 'null' THEN NULL WHEN 'integer' THEN 'integer:' || quote(${c}) ` +
  `WHEN 'real' THEN 'real:' || quote(${c}) ELSE typeof(${c}) || ':' || hex(${c}) END`

/** The smallest per-call argument limit a stock build ships (100 before 3.8, then 127, then 1000). */
// kovo-cap: physical:SQLITE_MAX_FUNCTION_ARG (SQLite's compiled per-call argument limit; rows split losslessly)
const SQLITE_MAX_FUNCTION_ARG = 100

/**
 * One `json_array` while the cells fit a call, else one per chunk, joined inside a single pair of brackets. `trim` takes
 * exactly each chunk's own brackets: a scalar cell renders as a quoted string, a number or `null`, none of which starts
 * or ends in one.
 */
const streamRows: DbEngineSql['streamRows'] = (cells, from) => {
  const calls: string[] = []
  for (let at = 0; at < cells.length; at += SQLITE_MAX_FUNCTION_ARG)
    calls.push(`json_array(${cells.slice(at, at + SQLITE_MAX_FUNCTION_ARG).join(', ')})`)
  const row =
    calls.length === 1
      ? calls[0]!
      : `'[' || ${calls.map(call => `trim(${call}, '[]')`).join(" || ',' || ")} || ']'`
  return `SELECT ${row} FROM ${from}`
}

const sql: DbEngineSql = {
  ident: doubleQuoted,
  readFrom: rel => qualifiedName(doubleQuoted, rel),
  insertInto: rel => qualifiedName(doubleQuoted, rel),
  // Every cell carries its own storage class, whatever form its column was declared to have.
  column: name => operand(doubleQuoted(name), 'by_storage_class'),
  nullOperand: () => operand('NULL', 'by_storage_class'),
  max: op => operand(`MAX(${op.sql})`, op.form),
  literal,
  // No uuid / json storage class: a `CAST(... AS UUID | JSON)` would apply NUMERIC affinity (`'550e...'` -> 550).
  typed: (_type, value) => literal(value),
  asText,
  digestCell,
  equals: (op, value) => `${asText(op)} = ${literal(value)} COLLATE BINARY`,
  // The left operand's collation governs `IN`: `COLLATE BINARY` there overrides a `NOCASE` column (as `equals` does).
  inTuples: (ops, tuples) =>
    ops.length === 1
      ? `(${asText(ops[0])}) COLLATE BINARY IN (${tuples.map(([value]) => literal(value)).join(', ')})`
      : anyTuple(ops.length, tuples, (i, value) => sql.equals(ops[i]!, value)),
  contains: (op, value) => `instr(${asText(op)}, ${literal(value)}) > 0`,
  streamRows,
}

// ------------------------------------------------------------------------------------------------ catalog

/**
 * SQLite type affinity (datatype3 §3.1), evaluated by the engine: INTEGER affinity iff the declared type names INT
 * (a 64-bit signed integer column), TEXT affinity iff it names CHAR / CLOB / TEXT and not INT.
 * Residual Heuristic (Debt): SQLite has no date/time, uuid, json or boolean storage class, so the standard SQL / ORM
 * declared type names are read from the declared type alone: DATE / TIME (`DATETIME`, `TIMESTAMP`) `temporal`, `UUID` /
 * `GUID` / `UNIQUEIDENTIFIER` `uuid` (stored as text in the app's own form), `JSON` `json`, `BOOL` `boolean`.
 * The date/time and `JSON` names are read BEFORE the TEXT-affinity names: an ORM declared type such as
 * `timestamp_with_timezone_text` / `datetime_text` / `json_text` names both, and its value is the app's temporal / JSON
 * form (an arbitrary text marker there breaks the app's own parser), never free text.
 */
const SQLITE_VALUE_CLASS =
  "CASE WHEN instr(upper(p.type), 'INT') > 0 THEN 'signed_int' " +
  "WHEN instr(upper(p.type), 'UUID') > 0 OR instr(upper(p.type), 'GUID') > 0 " +
  "OR instr(upper(p.type), 'UNIQUEIDENTIFIER') > 0 THEN 'uuid' " +
  "WHEN instr(upper(p.type), 'DATE') > 0 OR instr(upper(p.type), 'TIME') > 0 THEN 'temporal' " +
  "WHEN instr(upper(p.type), 'JSON') > 0 THEN 'json' " +
  "WHEN instr(upper(p.type), 'CHAR') > 0 OR instr(upper(p.type), 'CLOB') > 0 OR instr(upper(p.type), 'TEXT') > 0 " +
  "THEN 'text' WHEN instr(upper(p.type), 'BOOL') > 0 THEN 'boolean' ELSE 'other' END"

/**
 * The declared character length `n` of a TEXT-affinity `VARCHAR(n)` / `CHAR(n)` (the engine stores but never enforces
 * it, the app's own schema does), else NULL (unbounded).
 */
const TEXT_LENGTH =
  "CASE WHEN instr(upper(p.type), 'INT') = 0 AND instr(p.type, '(') > 0 AND (instr(upper(p.type), 'CHAR') > 0 " +
  "OR instr(upper(p.type), 'CLOB') > 0 OR instr(upper(p.type), 'TEXT') > 0) " +
  "THEN CAST(substr(p.type, instr(p.type, '(') + 1) AS INTEGER) ELSE NULL END"

/**
 * REAL affinity (datatype3 §3.1): the declared type names REAL / FLOA / DOUB and none of the INTEGER, TEXT or BLOB
 * names, which the engine reads first (`FLOATING POINT` holds INT). NUMERIC affinity is no float.
 */
const IS_FLOAT =
  "CASE WHEN instr(upper(p.type), 'INT') > 0 OR instr(upper(p.type), 'CHAR') > 0 " +
  "OR instr(upper(p.type), 'CLOB') > 0 OR instr(upper(p.type), 'TEXT') > 0 OR instr(upper(p.type), 'BLOB') > 0 THEN 0 " +
  "WHEN instr(upper(p.type), 'REAL') > 0 OR instr(upper(p.type), 'FLOA') > 0 OR instr(upper(p.type), 'DOUB') > 0 " +
  'THEN 1 ELSE 0 END'

/**
 * `DbColumnFill`: a default or the rowid alias is engine-filled; else NOT NULL or a key column (sqlite keys admit NULL)
 * is required. The alias is the one primary key with no index of its own: a composite, `WITHOUT ROWID` or
 * `INTEGER PRIMARY KEY DESC` key has one, and the engine allocates none of those. `pragma_table_info` never lists a
 * GENERATED column (only `pragma_table_xinfo` does).
 */
const FILL =
  "CASE WHEN p.dflt_value IS NOT NULL OR (p.pk > 0 AND upper(p.type) = 'INTEGER' AND NOT EXISTS " +
  "(SELECT 1 FROM pragma_index_list(m.name) AS pki WHERE pki.origin = 'pk')) THEN 'engine_filled' " +
  "WHEN p.\"notnull\" = 1 OR p.pk > 0 THEN 'required' ELSE 'nullable' END"

/** How a release lists the main database's tables, as `m`. */
interface TableList {
  readonly from: string
  /** The app's own tables among them. */
  readonly where: string
  /** The table holding the `AUTOINCREMENT` counters, created with the first such table. */
  readonly counters: string
}

/**
 * The engine's own table list: a virtual table (an FTS index) and the shadow tables backing it are index storage the
 * engine types itself, never read as rows of their own.
 */
const SQLITE_TABLES: TableList = {
  from: 'pragma_table_list AS m',
  where: "m.schema = 'main' AND m.type = 'table' AND m.name NOT LIKE 'sqlite\\_%' ESCAPE '\\'",
  counters: "m.schema = 'main' AND m.name = 'sqlite_sequence'",
}

/** SQLite before 3.37 has no `pragma_table_list`: `sqlite_master` tells a virtual table (no b-tree) but no shadow one. */
const SQLITE_TABLES_PRE_3_37: TableList = {
  from: 'sqlite_master AS m',
  where: "m.type = 'table' AND m.rootpage > 0 AND m.name NOT LIKE 'sqlite\\_%' ESCAPE '\\'",
  counters: "m.type = 'table' AND m.name = 'sqlite_sequence'",
}

/** The rowid-alias tables (a single-column key declared exactly `INTEGER`) no `sqlite_sequence` row tracks. */
function untrackedRowids(graph: DbSchemaGraph, tracked: ReadonlySet<string>): string[] {
  const untracked: string[] = []
  for (const [table, schema] of graph.tables) {
    const [pk, ...rest] = schema.primaryKey
    const rowidAlias =
      pk !== undefined &&
      rest.length === 0 &&
      schema.columns.get(pk)?.declaredType.toUpperCase() === 'INTEGER'
    if (rowidAlias && !tracked.has(table)) untracked.push(table)
  }
  return untracked
}

/** The `sqlite_sequence` row of every app table: the largest key an `AUTOINCREMENT` table ever allocated. */
function sequencesOver(tables: TableList): DbSequenceCatalog {
  const rows = streamQuery(
    streamRows,
    { t: 's.name', seq: 'CAST(s.seq AS TEXT)' },
    `${tables.from} JOIN sqlite_sequence AS s ON s.name = m.name WHERE ${tables.where}`,
  )
  return {
    present: streamQuery(streamRows, { n: 'm.name' }, `${tables.from} WHERE ${tables.counters}`),
    sql: rows.sql,
    countersOf: stdout =>
      decodeStreamQuery(rows, stdout, 'sqlite_sequence').map(r => {
        const table = textOf(r, 't', 'sqlite_sequence')
        return {
          sequence: table,
          access: 'raisable',
          next: integerOf(r, 'seq', 'sqlite_sequence') + 1n,
          ceiling: 2n ** 63n - 1n,
          ascending: true,
          key: { kind: 'primary_key_of', table },
          // `seq` is the largest key handed out: the next AUTOINCREMENT key is `seq + 1`.
          raiseTo: target =>
            `UPDATE sqlite_sequence SET seq = ${target - 1n} ` +
            `WHERE name = ${literal(table)} AND seq < ${target - 1n}`,
        }
      }),
    untrackedTables: untrackedRowids,
  }
}

/**
 * Every declared foreign key some row of the main database breaks. SQLite enforces none unless a connection opts in, so
 * the app's own writes may have left dangling references. A key whose parent columns are no key of the parent
 * (`foreign key mismatch`) fails the statement itself, so the read rejects.
 * Residual Heuristic (Debt): delete when the SQLite lab runner enforces `PRAGMA foreign_keys = ON` at engine level.
 */
const FOREIGN_KEY_VIOLATIONS = streamQuery(
  streamRows,
  { t: 'v."table"', rt: 'v.parent' },
  '(SELECT DISTINCT "table", parent FROM pragma_foreign_key_check) AS v ORDER BY 1',
)

/**
 * The catalog reads over `tables`. `CROSS JOIN` pins the join order: a table is filtered before its pragma runs, since
 * `pragma_table_info` of a virtual table whose module the client lacks fails the whole read.
 */
function readsOver(tables: TableList): DbCatalogReads {
  const over = (pragma: string, alias: string): string =>
    `${tables.from} CROSS JOIN ${pragma}(m.name) AS ${alias} WHERE ${tables.where}`
  return {
    columns: streamQuery(
      streamRows,
      {
        t: 'm.name',
        ns: 'NULL',
        rel: 'm.name',
        part: '0',
        denied: '0',
        c: 'p.name',
        ty: 'p.type',
        form: "'by_storage_class'",
        len: TEXT_LENGTH,
        fill: FILL,
        cls: SQLITE_VALUE_CLASS,
        // A declared `DECIMAL(p, s)` binds no cell: the engine stores any scale.
        scale: 'NULL',
        flt: IS_FLOAT,
        tiny1: '0',
      },
      over('pragma_table_info', 'p'),
    ),
    primaryKeys: streamQuery(
      streamRows,
      { t: 'm.name', c: 'p.name', seq: 'p.pk' },
      `${over('pragma_table_info', 'p')} AND p.pk > 0`,
    ),
    foreignKeys: streamQuery(
      streamRows,
      {
        t: 'm.name',
        k: 'f.id',
        seq: 'f.seq',
        c: 'f."from"',
        in: '1',
        rns: 'NULL',
        rt: 'f."table"',
        rc: 'f."to"',
      },
      over('pragma_foreign_key_list', 'f'),
    ),
    uniqueKeys: streamQuery(
      streamRows,
      { t: 'm.name', k: 'il.name', seq: 'ii.seqno + 1', c: 'ii.name' },
      `${tables.from} CROSS JOIN pragma_index_list(m.name) AS il CROSS JOIN pragma_index_info(il.name) AS ii ` +
        `WHERE ${tables.where} AND il."unique" = 1 AND il.partial = 0 AND il.origin <> 'pk' ` +
        'AND NOT EXISTS (SELECT 1 FROM pragma_index_info(il.name) AS x WHERE x.name IS NULL)',
    ),
    foreignKeyCheck: { kind: 'probe', violations: FOREIGN_KEY_VIOLATIONS },
    sequences: sequencesOver(tables),
  }
}

const CURRENT_READS = readsOver(SQLITE_TABLES)
const READS_PRE_3_37 = readsOver(SQLITE_TABLES_PRE_3_37)

function readsOf(version: string): DbCatalogReads {
  const [major, minor] = version.split('.').map(Number)
  if (!Number.isSafeInteger(major) || !Number.isSafeInteger(minor))
    throw new DbPlantProtocolError(`catalog_version: ${JSON.stringify(version)} is no version`)
  return major! > 3 || (major === 3 && minor! >= 37) ? CURRENT_READS : READS_PRE_3_37
}

// ------------------------------------------------------------------------------------------------ client

type SqliteConnection = Extract<DbConnection, { readonly engine: 'sqlite' }>

function sqliteConn(conn: DbConnection): SqliteConnection {
  if (conn.engine !== 'sqlite') throw new Error(`lab db driver: ${conn.engine} is no SQLite file`)
  return conn
}

async function resolve(
  conn: DbConnection,
  exec: Pick<DbPlantExecutor, 'run'>,
  signal: AbortSignal,
): Promise<ResolvedClient> {
  const file = sqliteConn(conn)
  const resolution = await resolveSqliteClient(file, exec, signal)
  if (resolution.kind === 'client') return resolution.client
  throw new Error(`sqlite ${file.file}: ${describeSqliteClientResolution(resolution)}`)
}

function argv(conn: DbConnection, client: ResolvedClient, mode: DbClientMode): string[] {
  if (client.kind === 'psql' || client.kind === 'mysql_family')
    throw new Error(`lab db driver: ${client.kind} is no SQLite client`)
  switch (mode.kind) {
    case 'session':
      return sqliteSessionArgv(sqliteConn(conn), client)
    case 'one_shot':
      return sqliteClientArgv(sqliteConn(conn), client, mode.sql, mode.access)
    case 'row_by_row':
      throw new Error('lab db driver: a SQLite client keeps the whole answer')
    case 'server_settings':
    case 'unlogged':
      throw new Error(`lab db driver: a SQLite file has no server (${mode.kind})`)
    default:
      return assertNever(mode)
  }
}

export const SQLITE_DRIVER: DbEngineDriver = {
  family: 'sqlite',
  sql,
  catalog: {
    reads: {
      kind: 'by_release',
      probe: { sql: 'SELECT json_array(sqlite_version())', keys: ['version'] },
      readsOf,
    },
    databases: { kind: 'file_scoped' },
  },
  wire: {
    resolve,
    argv,
    frame: (client, text, sentinel) =>
      client.kind === 'sqlite3_cli'
        ? `${statementFrame(text)}.print ${sentinel}\n`
        : sqliteScriptFrame(text, sentinel),
    // No isolation syntax: any transaction on a read-only connection is a snapshot from its first read on.
    openSnapshot: 'BEGIN',
  },
}
