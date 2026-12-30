/**
 * The MySQL / MariaDB driver (`driver.ts`), over `information_schema` and whichever family client the container ships.
 *
 * Stock MariaDB 11.x images ship only the `mariadb*` binaries (even when configured through the `MYSQL_*` env alias),
 * MySQL images only `mysql*`, and older MariaDB both; so {@link resolveMysqlFamilyBin} never assumes the binary from the
 * engine token.
 */
import type { DbCellForm, DbConnection, DbPlantExecutor } from '../db-plant.ts'
import { assertSandboxRuleArgv } from '../sandbox-rule.ts'
import { sharedWork } from '../until-aborted.ts'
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
  decodeStreamQuery,
  integerOf,
  passwordEnv,
  qualifiedName,
  statementFrame,
  streamQuery,
  textOf,
  utf8Hex,
} from './stream.ts'

const backQuoted = (name: string): string => `\`${name.replaceAll('`', '``')}\``

const operand = (sql: string, form: DbCellForm): SqlOperand => ({ sql, form }) as SqlOperand

function column(name: string, form: DbCellForm): SqlOperand {
  const cell = backQuoted(name)
  switch (form) {
    case 'text':
    case 'single_float':
      return operand(cell, form)
    case 'bytes_hex':
      return operand(`LOWER(HEX(${cell}))`, form)
    case 'by_storage_class':
      throw new Error(`lab db driver: ${cell} of a typed engine has no per-cell storage class`)
    default:
      return assertNever(form)
  }
}

const literal = (value: string): string => `CONVERT(X'${utf8Hex(value)}' USING utf8mb4)`
const binaryText = (op: SqlOperand): string => `CAST(CAST(${op.sql} AS CHAR) AS BINARY)`
const binaryLiteral = (value: string): string => `CAST(X'${utf8Hex(value)}' AS BINARY)`

/**
 * The text form, except a FLOAT: its text keeps about 6 significant digits, so it is widened (exactly) to a DOUBLE, whose
 * text reads back equal. The product does that on every release; `CAST(... AS DOUBLE)` is a syntax error before 8.0.17.
 */
function digestCell(op: SqlOperand): string {
  switch (op.form) {
    case 'single_float':
      return `CAST(${op.sql} * 1e0 AS CHAR)`
    case 'text':
    case 'bytes_hex':
    case 'by_storage_class':
      return `CAST(${op.sql} AS CHAR)`
    default:
      return assertNever(op.form)
  }
}

/** Never one aggregated cell: MariaDB cuts `JSON_ARRAYAGG` at `group_concat_max_len` (1 MiB by default). */
const streamRows: DbEngineSql['streamRows'] = (cells, from) =>
  `SELECT JSON_ARRAY(${cells.join(', ')}) FROM ${from}`

const sql: DbEngineSql = {
  ident: backQuoted,
  readFrom: rel => qualifiedName(backQuoted, rel),
  insertInto: rel => qualifiedName(backQuoted, rel),
  column,
  nullOperand: () => operand('NULL', 'text'),
  max: op => operand(`MAX(${op.sql})`, op.form),
  literal,
  typed: (type, value) => `CAST(${literal(value)} AS ${type})`,
  asText: op => `CAST(${op.sql} AS CHAR)`,
  digestCell,
  equals: (op, value) => `${binaryText(op)} = ${binaryLiteral(value)}`,
  inTuples: (ops, tuples) =>
    ops.length === 1
      ? `${binaryText(ops[0])} IN (${tuples.map(([value]) => binaryLiteral(value)).join(', ')})`
      : anyTuple(ops.length, tuples, (i, value) => sql.equals(ops[i]!, value)),
  contains: (op, value) => `LOCATE(${binaryLiteral(value)}, ${binaryText(op)}) > 0`,
  streamRows,
}

// ------------------------------------------------------------------------------------------------ catalog

/**
 * Residual Heuristic (Debt): the display width is all that tells a `TINYINT(1)` from a plain `TINYINT` (MySQL 8 shows
 * no other width). Delete when MySQL schema / query metadata replaces display-width inference.
 */
const IS_TINYINT1 = "c.COLUMN_TYPE LIKE 'tinyint(1)%'"

/**
 * The column's value class from its catalog type: character data (a charset, not `enum` / `set`), date/time, `enum`,
 * `json`, and the signed / `unsigned` integer types (a signed `tinyint` cannot hold the plant's fresh negative key, so it
 * stays `other`).
 * Residual Heuristic (Debt): MySQL has no boolean storage type, so `TINYINT(1)` is read as `boolean` from its declared
 * display width alone (`IS_TINYINT1`); `DbColumnSchema.mysqlTinyint1` marks each such column, so a reader that needs
 * the truth (a key, a cell outside `{0, 1}`) can refuse the guess.
 */
const MYSQL_VALUE_CLASS =
  "CASE WHEN c.CHARACTER_SET_NAME IS NOT NULL AND c.DATA_TYPE NOT IN ('enum', 'set') THEN 'text' " +
  "WHEN c.DATA_TYPE IN ('date', 'datetime', 'timestamp') THEN 'temporal' WHEN c.DATA_TYPE = 'enum' THEN 'enum' " +
  `WHEN c.DATA_TYPE = 'json' THEN 'json' WHEN ${IS_TINYINT1} THEN 'boolean' ` +
  "WHEN c.DATA_TYPE IN ('tinyint', 'smallint', 'mediumint', 'int', 'bigint') AND c.COLUMN_TYPE LIKE '%unsigned%' " +
  "THEN 'unsigned_int' WHEN c.DATA_TYPE IN ('smallint', 'mediumint', 'int', 'bigint') THEN 'signed_int' ELSE 'other' END"

/**
 * `DbColumnFill`: an `auto_increment`, a VIRTUAL / STORED GENERATED column (or an expression default,
 * `DEFAULT_GENERATED`) is engine-filled; a nullable column defaulting to NULL (MariaDB renders that default as the bare
 * word `NULL`, a string default stays quoted) is nullable; else no default is required and any other default engine-filled.
 */
const FILL =
  "CASE WHEN c.EXTRA LIKE '%auto_increment%' OR c.EXTRA LIKE '%GENERATED%' THEN 'engine_filled' " +
  "WHEN c.IS_NULLABLE = 'YES' AND (c.COLUMN_DEFAULT IS NULL OR c.COLUMN_DEFAULT = 'NULL') THEN 'nullable' " +
  "WHEN c.COLUMN_DEFAULT IS NULL THEN 'required' ELSE 'engine_filled' END"

/**
 * Raw bytes read as hex: `CAST(... AS CHAR)` of them errors, yields NULL or loses bytes to `?`. That holds for `bit` and
 * every spatial type too (MySQL 8 names `geometrycollection` `geomcollection`).
 */
const FORM =
  "CASE WHEN c.DATA_TYPE IN ('binary', 'varbinary', 'tinyblob', 'blob', 'mediumblob', 'longblob', 'bit', " +
  "'geometry', 'point', 'linestring', 'polygon', 'multipoint', 'multilinestring', 'multipolygon', " +
  "'geometrycollection', 'geomcollection') THEN 'bytes_hex' WHEN c.DATA_TYPE = 'float' THEN 'single_float' " +
  "ELSE 'text' END"

/** Every `AUTO_INCREMENT` column of the database's base tables, its counter and its integer type's byte width. */
const AUTO_INCREMENTS = streamQuery(
  streamRows,
  {
    t: 'tb.TABLE_NAME',
    ai: 'CAST(tb.AUTO_INCREMENT AS CHAR)',
    c: 'c.COLUMN_NAME',
    w:
      "CASE c.DATA_TYPE WHEN 'tinyint' THEN 1 WHEN 'smallint' THEN 2 WHEN 'mediumint' THEN 3 WHEN 'int' THEN 4 " +
      "WHEN 'bigint' THEN 8 ELSE 0 END",
    u: "CASE WHEN c.COLUMN_TYPE LIKE '%unsigned%' THEN 1 ELSE 0 END",
  },
  'information_schema.TABLES AS tb JOIN information_schema.COLUMNS AS c ' +
    'ON c.TABLE_SCHEMA = tb.TABLE_SCHEMA AND c.TABLE_NAME = tb.TABLE_NAME ' +
    "WHERE tb.TABLE_SCHEMA = DATABASE() AND tb.TABLE_TYPE = 'BASE TABLE' AND c.EXTRA LIKE '%auto_increment%'",
)

const sequences: DbSequenceCatalog = {
  present: null,
  sql: AUTO_INCREMENTS.sql,
  countersOf: stdout =>
    decodeStreamQuery(AUTO_INCREMENTS, stdout, 'auto_increment').map(r => {
      const name = textOf(r, 't', 'auto_increment')
      const width = integerOf(r, 'w', 'auto_increment')
      const signBits = 1n - integerOf(r, 'u', 'auto_increment')
      return {
        sequence: name,
        access: 'raisable',
        next: r.ai === null ? 1n : integerOf(r, 'ai', 'auto_increment'),
        ceiling: width === 0n ? 0n : 2n ** (8n * width - signBits) - 1n,
        ascending: true,
        key: {
          kind: 'column',
          relation: { kind: 'plain', schema: null, name },
          column: textOf(r, 'c', 'auto_increment'),
        },
        // The server itself never sets the counter below the column's greatest value.
        raiseTo: target => `ALTER TABLE ${backQuoted(name)} AUTO_INCREMENT = ${target}`,
      }
    }),
  untrackedTables: () => [],
}

const reads: DbCatalogReads = {
  columns: streamQuery(
    streamRows,
    {
      t: 'c.TABLE_NAME',
      ns: 'NULL',
      rel: 'c.TABLE_NAME',
      part: '0',
      denied: '0',
      c: 'c.COLUMN_NAME',
      ty: 'c.DATA_TYPE',
      form: FORM,
      len: 'c.CHARACTER_MAXIMUM_LENGTH',
      fill: FILL,
      cls: MYSQL_VALUE_CLASS,
      // `NUMERIC_SCALE` also answers 0 for an integer and the display scale of a `FLOAT(m, d)`.
      scale: "CASE WHEN c.DATA_TYPE = 'decimal' THEN c.NUMERIC_SCALE ELSE NULL END",
      flt: "CASE WHEN c.DATA_TYPE IN ('float', 'double') THEN 1 ELSE 0 END",
      tiny1: `CASE WHEN ${IS_TINYINT1} THEN 1 ELSE 0 END`,
    },
    'information_schema.COLUMNS AS c JOIN information_schema.TABLES AS tb ON tb.TABLE_SCHEMA = c.TABLE_SCHEMA ' +
      "AND tb.TABLE_NAME = c.TABLE_NAME WHERE c.TABLE_SCHEMA = DATABASE() AND tb.TABLE_TYPE = 'BASE TABLE'",
  ),
  primaryKeys: streamQuery(
    streamRows,
    { t: 'TABLE_NAME', c: 'COLUMN_NAME', seq: 'ORDINAL_POSITION' },
    "information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = DATABASE() AND CONSTRAINT_NAME = 'PRIMARY'",
  ),
  foreignKeys: streamQuery(
    streamRows,
    {
      t: 'TABLE_NAME',
      k: 'CONSTRAINT_NAME',
      seq: 'ORDINAL_POSITION',
      c: 'COLUMN_NAME',
      // The server compares the two schema names itself, under its own `lower_case_table_names` collation.
      in: 'CASE WHEN REFERENCED_TABLE_SCHEMA = TABLE_SCHEMA THEN 1 ELSE 0 END',
      rns: 'REFERENCED_TABLE_SCHEMA',
      rt: 'REFERENCED_TABLE_NAME',
      rc: 'REFERENCED_COLUMN_NAME',
    },
    'information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = DATABASE() AND REFERENCED_TABLE_NAME IS NOT NULL',
  ),
  uniqueKeys: streamQuery(
    streamRows,
    { t: 's.TABLE_NAME', k: 's.INDEX_NAME', seq: 's.SEQ_IN_INDEX', c: 's.COLUMN_NAME' },
    'information_schema.STATISTICS AS s ' +
      "WHERE s.TABLE_SCHEMA = DATABASE() AND s.NON_UNIQUE = 0 AND s.INDEX_NAME <> 'PRIMARY' " +
      'AND NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS AS x WHERE x.TABLE_SCHEMA = s.TABLE_SCHEMA ' +
      'AND x.TABLE_NAME = s.TABLE_NAME AND x.INDEX_NAME = s.INDEX_NAME AND x.COLUMN_NAME IS NULL)',
  ),
  foreignKeyCheck: { kind: 'server_checked' },
  sequences,
}

// ------------------------------------------------------------------------------------------------ client

/** The MySQL-family tool a caller needs: the SQL `client`, the logical `dump`er, or the `admin` utility. */
export type MysqlFamilyBinKind = 'client' | 'dump' | 'admin'

/** Each kind's binaries, MySQL spelling first (reversed for a `mariadb` engine). */
const RUNGS: Readonly<Record<MysqlFamilyBinKind, readonly [string, string]>> = {
  client: ['mysql', 'mariadb'],
  dump: ['mysqldump', 'mariadb-dump'],
  admin: ['mysqladmin', 'mariadb-admin'],
}

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/**
 * Per executor (so for exactly its lifetime), each key's shared resolution. Concurrent callers wait on one probe, each
 * under its own signal; a failed or aborted probe is never kept (`sharedWork`).
 */
const resolved = new WeakMap<
  Pick<DbPlantExecutor, 'run'>,
  Map<string, (signal: AbortSignal) => Promise<string>>
>()

/** The first of `rungs` whose own `--version` exits 0. */
async function probe(
  exec: Pick<DbPlantExecutor, 'run'>,
  container: string,
  rungs: readonly string[],
  kind: MysqlFamilyBinKind,
  signal: AbortSignal,
): Promise<string> {
  const absent: string[] = []
  for (const bin of rungs) {
    const probeArgv = ['exec', container, bin, '--version']
    assertSandboxRuleArgv(probeArgv, 'lab')
    try {
      await exec.run(probeArgv, signal)
      return bin
    } catch (err) {
      signal.throwIfAborted()
      absent.push(`${bin}: ${errText(err)}`)
    }
  }
  throw new Error(`no MySQL-family ${kind} binary in ${container} (${absent.join('; ')})`)
}

/** The first `kind` binary of the MySQL family `container` runs, `preferredEngine`'s own spelling first. */
export async function resolveMysqlFamilyBin(
  exec: Pick<DbPlantExecutor, 'run'>,
  container: string,
  preferredEngine: 'mysql' | 'mariadb',
  kind: MysqlFamilyBinKind,
  signal: AbortSignal,
): Promise<string> {
  const byKey = resolved.get(exec) ?? new Map<string, (signal: AbortSignal) => Promise<string>>()
  resolved.set(exec, byKey)
  const key = `${container}\u0000${kind}\u0000${preferredEngine}`
  let join = byKey.get(key)
  if (join === undefined) {
    const [mysqlBin, mariadbBin] = RUNGS[kind]
    const rungs = preferredEngine === 'mariadb' ? [mariadbBin, mysqlBin] : [mysqlBin, mariadbBin]
    join = sharedWork(shared => probe(exec, container, rungs, kind, shared))
    byKey.set(key, join)
  }
  return join(signal)
}

type MysqlConnection = DbConnection & { readonly engine: 'mysql' | 'mariadb' }

const isMysqlFamily = (conn: DbConnection): conn is MysqlConnection =>
  conn.engine === 'mysql' || conn.engine === 'mariadb'

async function resolve(
  conn: DbConnection,
  exec: Pick<DbPlantExecutor, 'run'>,
  signal: AbortSignal,
): Promise<ResolvedClient> {
  if (!isMysqlFamily(conn)) throw new Error(`lab db driver: ${conn.engine} is no MySQL family`)
  const bin = await resolveMysqlFamilyBin(exec, conn.container, conn.engine, 'client', signal)
  return { kind: 'mysql_family', bin }
}

function argv(conn: DbConnection, client: ResolvedClient, mode: DbClientMode): string[] {
  if (!isMysqlFamily(conn) || client.kind !== 'mysql_family')
    throw new Error(`lab db driver: ${client.kind} on ${conn.engine} is no MySQL-family client`)
  const exec = (flags: readonly string[], tail: readonly string[]): string[] => [
    ...['exec', ...flags, ...passwordEnv(conn.auth, 'MYSQL_PWD'), conn.container, client.bin],
    // With `LANG` unset the client's own charset default is `latin1`, which turns other text into `?`.
    ...['--batch', '--raw', '--skip-column-names', '--default-character-set=utf8mb4'],
    ...[`--user=${conn.user}`, `--database=${conn.database}`, ...tail],
  ]
  switch (mode.kind) {
    case 'session':
      return exec(['-i'], ['--unbuffered'])
    case 'one_shot':
    case 'server_settings':
      return exec([], [`--execute=${mode.sql}`])
    case 'row_by_row':
      return exec([], ['--quick', `--execute=${mode.sql}`])
    case 'unlogged':
      return exec([], [`--execute=SET SESSION sql_log_off = 1; ${mode.sql}`])
    default:
      return assertNever(mode)
  }
}

export const MYSQL_MARIADB_DRIVER: DbEngineDriver = {
  family: 'mysql_mariadb',
  sql,
  catalog: {
    reads: { kind: 'any_release', reads },
    databases: {
      kind: 'server_catalog',
      others: streamQuery(
        streamRows,
        { n: 'SCHEMA_NAME' },
        'information_schema.SCHEMATA ' +
          "WHERE SCHEMA_NAME NOT IN ('information_schema', 'performance_schema', 'mysql', 'sys') " +
          "AND SCHEMA_NAME NOT LIKE '#mysql50#%' AND SCHEMA_NAME <> DATABASE()",
      ),
      login: 'admin',
      isPlainName: () => true,
    },
  },
  wire: {
    resolve,
    argv,
    frame: (_client, text, sentinel) => `${statementFrame(text)}SELECT '${sentinel}';\n`,
    openSnapshot:
      'SET TRANSACTION ISOLATION LEVEL REPEATABLE READ;\n' +
      'START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY',
  },
}
