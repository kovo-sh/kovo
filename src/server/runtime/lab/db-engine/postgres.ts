/** PostgreSQL's driver (`driver.ts`), over `pg_catalog` and `psql`. */
import type { DbCellForm, DbConnection } from '../db-plant.ts'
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
  doubleQuoted,
  integerOf,
  passwordEnv,
  qualifiedName,
  statementFrame,
  streamQuery,
  textOf,
  utf8Hex,
} from './stream.ts'

const operand = (sql: string, form: DbCellForm): SqlOperand => ({ sql, form }) as SqlOperand

function column(name: string, form: DbCellForm): SqlOperand {
  const cell = doubleQuoted(name)
  switch (form) {
    case 'text':
      return operand(cell, form)
    case 'bytes_hex':
      return operand(`encode(${cell}, 'hex')`, form)
    case 'single_float':
      throw new Error(`lab db driver: ${cell} of Postgres is no MySQL FLOAT`)
    case 'by_storage_class':
      throw new Error(`lab db driver: ${cell} of a typed engine has no per-cell storage class`)
    default:
      return assertNever(form)
  }
}

const literal = (value: string): string =>
  `convert_from(decode('${utf8Hex(value)}', 'hex'), 'UTF8')`

/**
 * `op`'s text form under the explicit binary `"C"` collation, so a comparison never takes the column's own one: a
 * `citext` / ICU (possibly nondeterministic, case-insensitive) collation would widen `=` past binary equality, and
 * `strpos` refuses a nondeterministic collation outright.
 */
const binaryText = (op: SqlOperand): string => `CAST(${op.sql} AS text) COLLATE "C"`

/** The cast of an array constructor applies to each element, and an array has no per-call argument limit. */
const streamRows: DbEngineSql['streamRows'] = (cells, from) =>
  `SELECT to_json(ARRAY[${cells.join(', ')}]::text[]) FROM ${from}`

const sql: DbEngineSql = {
  ident: doubleQuoted,
  readFrom: rel =>
    rel.kind === 'partitioned'
      ? qualifiedName(doubleQuoted, rel)
      : `ONLY ${qualifiedName(doubleQuoted, rel)}`,
  insertInto: rel => qualifiedName(doubleQuoted, rel),
  column,
  nullOperand: () => operand('NULL', 'text'),
  max: op => operand(`MAX(${op.sql})`, op.form),
  literal,
  typed: (type, value) => `CAST(${literal(value)} AS ${type})`,
  asText: op => `CAST(${op.sql} AS text)`,
  digestCell: op => `CAST(${op.sql} AS text)`,
  equals: (op, value) => `${binaryText(op)} = ${literal(value)}`,
  inTuples: (ops, tuples) =>
    ops.length === 1
      ? `${binaryText(ops[0])} IN (${tuples.map(([value]) => literal(value)).join(', ')})`
      : anyTuple(ops.length, tuples, (i, value) => sql.equals(ops[i]!, value)),
  contains: (op, value) => `strpos(${binaryText(op)}, ${literal(value)}) > 0`,
  streamRows,
}

// ------------------------------------------------------------------------------------------------ catalog

/**
 * The relations of the graph (`cl` a `pg_class` row, `ns` its namespace): every ordinary or partitioned table of every
 * non-system schema the session may use. A partition is storage of its partitioned parent, which already reads each of
 * its rows, so it is never a table of its own.
 */
const TABLES =
  "cl.relkind IN ('r', 'p') AND NOT cl.relispartition " +
  "AND ns.nspname NOT IN ('pg_catalog', 'information_schema') AND ns.nspname NOT LIKE 'pg\\_%' " +
  "AND has_schema_privilege(ns.oid, 'USAGE')"

/** One name of a graph key: quoted only where it holds a `.` or a `"`, so no two pairs of names share a key. */
const keyPart = (name: string): string =>
  `CASE WHEN strpos(${name}, '.') = 0 AND strpos(${name}, '"') = 0 THEN ${name} ` +
  `ELSE '"' || replace(${name}, '"', '""') || '"' END`

/**
 * A relation's graph key, a function of its catalog row alone: its bare name in `public`, the schema every Postgres
 * database is created with, else `schema.table`. It reads no session setting (`search_path`, `quote_all_identifiers`),
 * so two logins, or an app's database and its fork, name one relation alike. A bare name holding a `.` is qualified
 * too, so two relations never share a key.
 */
const canonicalRelationKey = (cl: string, ns: string): string => {
  const [schema, name] = [`CAST(${ns}.nspname AS text)`, `CAST(${cl}.relname AS text)`]
  return (
    `CASE WHEN ${schema} = 'public' AND strpos(${name}, '.') = 0 THEN ${name} ` +
    `ELSE ${keyPart(schema)} || '.' || ${keyPart(name)} END`
  )
}

/**
 * Column `a`'s type as `ty`, every domain layer unwrapped to the type it stores: a domain's own length modifier applies
 * where the column declares none, and a `NOT NULL` at any layer (`nn`) binds the column.
 */
const COLUMN_TYPE =
  'LATERAL (WITH RECURSIVE u(id, typmod, nn) AS (SELECT a.atttypid, a.atttypmod, a.attnotnull UNION ALL ' +
  'SELECT dt.typbasetype, CASE WHEN u.typmod = -1 THEN dt.typtypmod ELSE u.typmod END, u.nn OR dt.typnotnull ' +
  "FROM u JOIN pg_catalog.pg_type AS dt ON dt.oid = u.id WHERE dt.typtype = 'd') " +
  'SELECT bt.oid, bt.typname, bt.typcategory, u.typmod, u.nn ' +
  "FROM u JOIN pg_catalog.pg_type AS bt ON bt.oid = u.id WHERE bt.typtype <> 'd') AS ty"

/**
 * The column's value class from its (domain-unwrapped) type's own catalog row, never the column's name: the engine's
 * integer / `uuid` / `json` types by `pg_type.typname`, else its `typcategory` (`S` string, `D` date/time, `B` boolean,
 * `E` enum). Arrays (`A`) and every other category are `other`.
 */
const VALUE_CLASS =
  "CASE WHEN ty.typname IN ('int2', 'int4', 'int8') THEN 'signed_int' " +
  "WHEN ty.typname = 'uuid' THEN 'uuid' WHEN ty.typname IN ('json', 'jsonb') THEN 'json' " +
  "ELSE CASE ty.typcategory WHEN 'S' THEN 'text' WHEN 'D' THEN 'temporal' WHEN 'B' THEN 'boolean' " +
  "WHEN 'E' THEN 'enum' ELSE 'other' END END"

/** Declared character length: only `bpchar` / `varchar` carry one in `typmod` (plus the 4-byte varlena header). */
const LENGTH =
  "CASE WHEN ty.typname IN ('bpchar', 'varchar') AND ty.typmod <> -1 THEN ty.typmod - 4 ELSE NULL END"

/**
 * The scale of a `NUMERIC(p, s)`: the low 11 bits of its `typmod` (after the 4-byte varlena header), signed since
 * Postgres 15 (`NUMERIC(3, -2)`). A bare `NUMERIC` declares none: each value keeps its own.
 */
const SCALE =
  "CASE WHEN ty.typname = 'numeric' AND ty.typmod <> -1 " +
  'THEN (((ty.typmod - 4) & 2047) # 1024) - 1024 ELSE NULL END'

const IS_FLOAT = "CASE WHEN ty.typname IN ('float4', 'float8') THEN 1 ELSE 0 END"

/**
 * `DbColumnFill`: a default, an identity or a GENERATED ALWAYS column (its expression is a `pg_attrdef` default too) is
 * engine-filled (naming a generated column is an engine error); else NOT NULL is required.
 */
const FILL =
  "CASE WHEN a.atthasdef OR a.attidentity <> '' THEN 'engine_filled' WHEN ty.nn THEN 'required' ELSE 'nullable' END"

/**
 * The key columns of every `contype` constraint, read from `pg_constraint` by table OID (`conrelid`) and key position
 * (`conkey` / `confkey` ordinality): constraint NAMES are only unique per table in Postgres, so a name join over
 * `information_schema` multiplies same-named constraints of two tables into phantom composite keys, and drops a foreign
 * key whose referenced unique index carries no constraint. Both ends render as graph keys (`canonicalRelationKey`), so a foreign key
 * resolves within and across schemas and never aliases a same-named table of another one.
 * A foreign key to a partitioned table also stores one clone row per referenced partition under the SAME `conrelid`
 * (`conparentid` = the referencing table's own constraint): those clones are skipped, the parent row carries the key.
 */
const constraintColumns = (contype: 'p' | 'f'): string =>
  'pg_catalog.pg_constraint AS con JOIN pg_catalog.pg_class AS cl ON cl.oid = con.conrelid ' +
  'JOIN pg_catalog.pg_namespace AS ns ON ns.oid = cl.relnamespace ' +
  (contype === 'f'
    ? 'JOIN pg_catalog.pg_class AS rcl ON rcl.oid = con.confrelid ' +
      'JOIN pg_catalog.pg_namespace AS rns ON rns.oid = rcl.relnamespace ' +
      'CROSS JOIN LATERAL unnest(con.conkey, con.confkey) WITH ORDINALITY AS k(attnum, refattnum, seq) ' +
      'JOIN pg_catalog.pg_attribute AS ra ON ra.attrelid = con.confrelid AND ra.attnum = k.refattnum '
    : 'CROSS JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS k(attnum, seq) ') +
  'JOIN pg_catalog.pg_attribute AS a ON a.attrelid = con.conrelid AND a.attnum = k.attnum ' +
  `WHERE con.contype = '${contype}' AND ${TABLES}` +
  (contype === 'f'
    ? ' AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint AS pc ' +
      'WHERE pc.oid = con.conparentid AND pc.conrelid = con.conrelid)'
    : '')

/**
 * Every sequence of the server's non-system schemas with its state (`pg_sequences`, text so int8 stays exact) and the
 * column owning it (`pg_depend`: `a` SERIAL / OWNED BY, `i` identity). `denied`: raising it reads the sequence, calls
 * `setval` (`UPDATE`) and needs the owning column's greatest value, so one refused sequence never fails the others.
 */
const SEQUENCES = streamQuery(
  streamRows,
  {
    ns: 'sn.nspname',
    s: 's.relname',
    oid: 's.oid',
    last: 'ps.last_value',
    start: 'ps.start_value',
    max: 'ps.max_value',
    inc: 'ps.increment_by',
    tns: 'tn.nspname',
    t: 't.relname',
    c: 'a.attname',
    denied:
      "CASE WHEN NOT has_schema_privilege(sn.oid, 'USAGE') OR NOT has_sequence_privilege(s.oid, 'SELECT') " +
      "OR NOT has_sequence_privilege(s.oid, 'UPDATE') OR (a.attnum IS NOT NULL " +
      "AND NOT (has_schema_privilege(tn.oid, 'USAGE') AND has_column_privilege(t.oid, a.attnum, 'SELECT'))) " +
      'THEN 1 ELSE 0 END',
  },
  'pg_catalog.pg_class AS s JOIN pg_catalog.pg_namespace AS sn ON sn.oid = s.relnamespace ' +
    'JOIN pg_catalog.pg_sequences AS ps ON ps.schemaname = sn.nspname AND ps.sequencename = s.relname ' +
    "LEFT JOIN pg_catalog.pg_depend AS dep ON dep.classid = 'pg_catalog.pg_class'::regclass AND dep.objid = s.oid " +
    "AND dep.refclassid = 'pg_catalog.pg_class'::regclass AND dep.deptype IN ('a', 'i') " +
    'LEFT JOIN pg_catalog.pg_class AS t ON t.oid = dep.refobjid ' +
    'LEFT JOIN pg_catalog.pg_namespace AS tn ON tn.oid = t.relnamespace ' +
    'LEFT JOIN pg_catalog.pg_attribute AS a ON a.attrelid = dep.refobjid AND a.attnum = dep.refobjsubid ' +
    "WHERE s.relkind = 'S' AND sn.nspname NOT IN ('pg_catalog', 'information_schema') " +
    "AND sn.nspname NOT LIKE 'pg\\_%'",
)

const sequences: DbSequenceCatalog = {
  present: null,
  sql: SEQUENCES.sql,
  countersOf: stdout =>
    decodeStreamQuery(SEQUENCES, stdout, 'sequences').map(r => {
      const oid = integerOf(r, 'oid', 'sequences')
      const inc = integerOf(r, 'inc', 'sequences')
      const [schema, name] = [textOf(r, 'ns', 'sequences'), textOf(r, 's', 'sequences')]
      const from = qualifiedName(doubleQuoted, { kind: 'plain', schema, name })
      return {
        sequence: `${schema}.${name}`,
        access: textOf(r, 'denied', 'sequences') === '0' ? 'raisable' : 'denied',
        next:
          r.last === null
            ? integerOf(r, 'start', 'sequences')
            : integerOf(r, 'last', 'sequences') + inc,
        ceiling: integerOf(r, 'max', 'sequences'),
        ascending: inc > 0n,
        key:
          r.tns === null || r.t === null || r.c === null
            ? { kind: 'untied' }
            : {
                kind: 'column',
                relation: { kind: 'plain', schema: r.tns, name: r.t },
                column: r.c,
              },
        // Guarded by the sequence's own state, so a stale catalog read never lowers it (`is_called`: next = last + inc).
        raiseTo: target =>
          `SELECT setval(CAST(${oid} AS oid)::regclass, ${target}, false) FROM ${from} ` +
          `WHERE last_value < ${target} - CASE WHEN is_called THEN ${inc} ELSE 0 END`,
      }
    }),
  untrackedTables: () => [],
}

const reads: DbCatalogReads = {
  columns: streamQuery(
    streamRows,
    {
      t: canonicalRelationKey('cl', 'ns'),
      ns: 'ns.nspname',
      rel: 'cl.relname',
      part: "CASE WHEN cl.relkind = 'p' THEN 1 ELSE 0 END",
      denied: "CASE WHEN has_column_privilege(cl.oid, a.attnum, 'SELECT') THEN 0 ELSE 1 END",
      c: 'a.attname',
      ty: 'format_type(ty.oid, NULL)',
      form: "CASE WHEN ty.typname = 'bytea' THEN 'bytes_hex' ELSE 'text' END",
      len: LENGTH,
      fill: FILL,
      cls: VALUE_CLASS,
      scale: SCALE,
      flt: IS_FLOAT,
      tiny1: '0',
    },
    'pg_catalog.pg_attribute AS a JOIN pg_catalog.pg_class AS cl ON cl.oid = a.attrelid ' +
      'JOIN pg_catalog.pg_namespace AS ns ON ns.oid = cl.relnamespace ' +
      `CROSS JOIN ${COLUMN_TYPE} WHERE a.attnum > 0 AND NOT a.attisdropped AND ${TABLES}`,
  ),
  primaryKeys: streamQuery(
    streamRows,
    { t: canonicalRelationKey('cl', 'ns'), c: 'a.attname', seq: 'k.seq' },
    constraintColumns('p'),
  ),
  foreignKeys: streamQuery(
    streamRows,
    {
      t: canonicalRelationKey('cl', 'ns'),
      k: 'con.conname',
      seq: 'k.seq',
      c: 'a.attname',
      in: '1',
      rns: 'NULL',
      rt: canonicalRelationKey('rcl', 'rns'),
      rc: 'ra.attname',
    },
    constraintColumns('f'),
  ),
  uniqueKeys: streamQuery(
    streamRows,
    { t: canonicalRelationKey('cl', 'ns'), k: 'ic.relname', seq: 'k.seq', c: 'a.attname' },
    'pg_catalog.pg_index AS i ' +
      'JOIN pg_catalog.pg_class AS cl ON cl.oid = i.indrelid JOIN pg_catalog.pg_class AS ic ON ic.oid = i.indexrelid ' +
      'JOIN pg_catalog.pg_namespace AS ns ON ns.oid = cl.relnamespace ' +
      'CROSS JOIN LATERAL unnest(CAST(i.indkey AS int2[])) WITH ORDINALITY AS k(attnum, seq) ' +
      'JOIN pg_catalog.pg_attribute AS a ON a.attrelid = i.indrelid AND a.attnum = k.attnum ' +
      'WHERE i.indisunique AND NOT i.indisprimary AND i.indexprs IS NULL AND i.indpred IS NULL ' +
      `AND k.seq <= i.indnkeyatts AND ${TABLES}`,
  ),
  foreignKeyCheck: { kind: 'server_checked' },
  sequences,
}

// ------------------------------------------------------------------------------------------------ client

/** The client's encoding and time zone, whatever the container's own environment. */
const WIRE_PINS = ['--env', 'PGCLIENTENCODING=UTF8', '--env', 'PGTZ=UTC']

/**
 * `psql` keeps the whole answer of a `SELECT`, and none of a `COPY`. The two marks are characters JSON escapes, so no line of
 * `streamRows` holds one, and CSV prints each as it is.
 */
const copiedOut = (select: string): string =>
  `COPY (${select}) TO STDOUT WITH (FORMAT csv, QUOTE E'\\x01', DELIMITER E'\\x02')`

function argv(conn: DbConnection, client: ResolvedClient, mode: DbClientMode): string[] {
  if (conn.engine !== 'postgres' || client.kind !== 'psql')
    throw new Error(`lab db driver: ${client.kind} on ${conn.engine} is no postgres client`)
  const exec = (flags: readonly string[], env: readonly string[], tail: readonly string[]) => [
    ...['exec', ...flags, ...passwordEnv(conn.auth, 'PGPASSWORD'), ...env, conn.container],
    ...['psql', '--no-psqlrc', '--quiet', '--tuples-only', '--no-align', '--set=ON_ERROR_STOP=1'],
    ...[`--username=${conn.user}`, `--dbname=${conn.database}`, ...tail],
  ]
  switch (mode.kind) {
    case 'session':
      return exec(['-i'], WIRE_PINS, [])
    case 'one_shot':
      return exec([], WIRE_PINS, [`--command=${mode.sql}`])
    case 'row_by_row':
      return exec([], WIRE_PINS, [`--command=${copiedOut(mode.sql)}`])
    case 'server_settings':
      return exec([], [], [`--command=${mode.sql}`])
    case 'unlogged':
      // A command of its own: the server logs a simple query's text before running any statement of it.
      return exec(
        [],
        [...WIRE_PINS, '--env', 'PGAPPNAME=kovo'],
        ["--command=SET log_statement = 'none'", `--command=${mode.sql}`],
      )
    default:
      return assertNever(mode)
  }
}

export const POSTGRES_DRIVER: DbEngineDriver = {
  family: 'postgres',
  sql,
  catalog: {
    reads: { kind: 'any_release', reads },
    databases: {
      kind: 'server_catalog',
      others: streamQuery(
        streamRows,
        { n: 'datname' },
        'pg_catalog.pg_database WHERE NOT datistemplate AND datallowconn AND datname <> current_database()',
      ),
      login: 'own',
      // `psql` reads a `--dbname` holding `=` or a URI scheme as a connection string.
      isPlainName: name => !name.includes('=') && !name.includes('://'),
    },
  },
  wire: {
    resolve: () => Promise.resolve({ kind: 'psql' }),
    argv,
    frame: (_client, text, sentinel) => `${statementFrame(text)}\\echo ${sentinel}\n`,
    openSnapshot: 'BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY',
  },
}
