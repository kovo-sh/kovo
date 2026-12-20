/**
 * Engine dialects of the lab DB plant (`layer: runtime`, `db-plant.ts` sibling): identifier quoting, hex-encoded text
 * literals and the catalog introspection SQL per engine. Every value literal is hex-encoded and every identifier is
 * one the catalog returned, quoted per engine, so no caller string is ever spliced into SQL text.
 */
import type { DbEngine } from './db-plant.ts'

// ---------------------------------------------------------------------------
// Engine dialects
// ---------------------------------------------------------------------------

interface Dialect {
  readonly ident: (name: string) => string
  /** Text literal of `value`, hex-encoded so no byte of it is SQL syntax. */
  readonly text: (value: string) => string
  /** `column` rendered as text (the form `DbRowRef.pk` and readbacks carry). */
  readonly asText: (column: string) => string
  /** Exact (binary) text equality of `column` and `value`. */
  readonly equals: (column: string, value: string) => string
  /** Binary equality of `column`'s handle form (text before the first `@`, lower-cased, `_` -> `-`) and `value`. */
  readonly handleFormEquals: (column: string, value: string) => string
  /** Binary (case-sensitive, wildcard-free) containment of `value` anywhere in `column`'s text form. */
  readonly contains: (column: string, value: string) => string
  /** One JSON-array cell aggregating `object` (JSON object expr over `pairs`) across the matched rows. */
  readonly jsonRows: (pairs: readonly (readonly [string, string])[], from: string) => string
  /** `value` as the engine's own `uuid` / `json` type (the form a column of that value class assigns from). */
  readonly typed: (type: 'UUID' | 'JSON', value: string) => string
  readonly introspection: Introspection
}

interface Introspection {
  readonly columns: string
  readonly primaryKeys: string
  readonly foreignKeys: string
  /**
   * Key columns of every non-primary, non-partial UNIQUE index / constraint over plain columns (`k` index, `seq` key
   * order): a partial index (`... WHERE deleted_at IS NULL`) constrains only its predicate's rows, never the table.
   */
  readonly uniqueKeys: string
  readonly rowPolicies: string | null
}

const hex = (value: string): string => Buffer.from(value, 'utf8').toString('hex')
const doubleQuoted = (name: string): string => `"${name.replaceAll('"', '""')}"`
const pairList = (pairs: readonly (readonly [string, string])[]): string =>
  pairs.map(([k, v]) => `'${k}', ${v}`).join(', ')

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
const SQLITE_TEXT_LENGTH =
  "CASE WHEN instr(upper(p.type), 'INT') = 0 AND instr(p.type, '(') > 0 AND (instr(upper(p.type), 'CHAR') > 0 " +
  "OR instr(upper(p.type), 'CLOB') > 0 OR instr(upper(p.type), 'TEXT') > 0) " +
  "THEN CAST(substr(p.type, instr(p.type, '(') + 1) AS INTEGER) ELSE NULL END"

/**
 * `DbColumnFill`: a default or the `INTEGER` rowid alias is engine-filled; else NOT NULL or a key column (sqlite keys
 * admit NULL) is required. `pragma_table_info` never lists a GENERATED column (only `pragma_table_xinfo` does).
 */
const SQLITE_FILL =
  "CASE WHEN p.dflt_value IS NOT NULL OR (p.pk > 0 AND upper(p.type) = 'INTEGER') THEN 'engine_filled' " +
  "WHEN p.\"notnull\" = 1 OR p.pk > 0 THEN 'required' ELSE 'nullable' END"

const PG_BASE_TABLES =
  "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'"

/**
 * The column's value class from its type's own catalog row (never its name): the engine's integer / `uuid` / `json`
 * types by `pg_type.typname`, else its `typcategory` (`S` string, `D` date/time, `B` boolean, `E` enum).
 * Domains render their base type in `udt_name`; arrays (`A`) and every other category are `other`.
 */
const PG_VALUE_CLASS =
  "COALESCE((SELECT CASE WHEN ty.typname IN ('int2', 'int4', 'int8') THEN 'signed_int' " +
  "WHEN ty.typname = 'uuid' THEN 'uuid' WHEN ty.typname IN ('json', 'jsonb') THEN 'json' " +
  "ELSE CASE ty.typcategory WHEN 'S' THEN 'text' WHEN 'D' THEN 'temporal' WHEN 'B' THEN 'boolean' " +
  "WHEN 'E' THEN 'enum' ELSE 'other' END END " +
  'FROM pg_catalog.pg_type AS ty JOIN pg_catalog.pg_namespace AS ns ON ns.oid = ty.typnamespace ' +
  "WHERE ty.typname = c.udt_name AND ns.nspname = c.udt_schema), 'other')"

/**
 * `DbColumnFill`: a default, an identity or a GENERATED ALWAYS (stored) column is engine-filled (naming a generated
 * column is an engine error); else NOT NULL is required.
 */
const PG_FILL =
  "CASE WHEN c.column_default IS NOT NULL OR c.is_identity = 'YES' OR c.is_generated <> 'NEVER' " +
  "THEN 'engine_filled' WHEN c.is_nullable = 'NO' THEN 'required' ELSE 'nullable' END"

/** The OID of the session's current schema (every catalog row below is scoped to it, like the column query). */
const PG_CURRENT_NAMESPACE =
  '(SELECT n.oid FROM pg_catalog.pg_namespace AS n WHERE n.nspname = current_schema())'

/**
 * Key columns of every `contype` constraint, read from `pg_constraint` by table OID (`conrelid`) and key position
 * (`conkey` / `confkey` ordinality): constraint NAMES are only unique per table in Postgres, so a name join over
 * `information_schema` multiplies same-named constraints of two tables into phantom composite keys, and drops a foreign
 * key whose referenced unique index carries no constraint. A referenced table outside the current schema renders
 * schema-qualified, so it can never alias a same-named table of the graph (the walk refuses it: no primary key).
 * A foreign key to a partitioned table also stores one clone row per referenced partition under the SAME `conrelid`
 * (`conparentid` = the referencing table's own constraint): those clones are skipped, the parent row carries the key.
 */
const pgConstraintColumns = (contype: 'p' | 'f', object: string): string =>
  `SELECT COALESCE(json_agg(json_build_object(${object})), '[]'::json) ` +
  'FROM pg_catalog.pg_constraint AS con JOIN pg_catalog.pg_class AS cl ON cl.oid = con.conrelid ' +
  (contype === 'f'
    ? 'JOIN pg_catalog.pg_class AS rcl ON rcl.oid = con.confrelid ' +
      'JOIN pg_catalog.pg_namespace AS rns ON rns.oid = rcl.relnamespace ' +
      'CROSS JOIN LATERAL unnest(con.conkey, con.confkey) WITH ORDINALITY AS k(attnum, refattnum, seq) ' +
      'JOIN pg_catalog.pg_attribute AS ra ON ra.attrelid = con.confrelid AND ra.attnum = k.refattnum '
    : 'CROSS JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS k(attnum, seq) ') +
  'JOIN pg_catalog.pg_attribute AS a ON a.attrelid = con.conrelid AND a.attnum = k.attnum ' +
  `WHERE con.contype = '${contype}' AND cl.relnamespace = ${PG_CURRENT_NAMESPACE}` +
  (contype === 'f'
    ? ' AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint AS pc ' +
      'WHERE pc.oid = con.conparentid AND pc.conrelid = con.conrelid)'
    : '')

/**
 * `column`'s text form under the explicit binary `"C"` collation, so a comparison never takes the column's own one: a
 * `citext` / ICU (possibly nondeterministic, case-insensitive) collation would widen `=` past binary equality, and
 * `strpos` / `split_part` refuse a nondeterministic collation outright.
 */
const pgBinaryText = (column: string): string => `CAST(${column} AS text) COLLATE "C"`

/**
 * PostgreSQL's `FUNC_MAX_ARGS` (compiled default 100): `json_build_object` takes one argument per key and per value,
 * so a call holds at most 50 pairs (a wide table's row of >= 50 columns otherwise errors "cannot pass more than 100
 * arguments to a function").
 */
// kovo-cap: physical:PG_FUNC_MAX_ARGS (PostgreSQL's compiled per-call argument limit, never a budget)
const PG_FUNC_MAX_ARGS = 100
const PG_PAIRS_PER_CALL = PG_FUNC_MAX_ARGS / 2

/**
 * One JSON object over `pairs` for ANY pair count: a single `json_build_object` while the pairs fit one call, else
 * one call per 50-pair chunk merged by jsonb `||` (one binary operator per merge, never a wider call) and cast back to
 * `json`. Keys are unique per object, so the merge only concatenates; values keep their json rendering.
 */
function pgJsonObject(pairs: readonly (readonly [string, string])[]): string {
  const calls: string[] = []
  for (let at = 0; at < pairs.length || at === 0; at += PG_PAIRS_PER_CALL)
    calls.push(`json_build_object(${pairList(pairs.slice(at, at + PG_PAIRS_PER_CALL))})`)
  return calls.length === 1 ? calls[0]! : `(${calls.map(c => `${c}::jsonb`).join(' || ')})::json`
}

const POSTGRES: Dialect = {
  ident: doubleQuoted,
  text: v => `convert_from(decode('${hex(v)}', 'hex'), 'UTF8')`,
  asText: c => `CAST(${c} AS text)`,
  equals: (c, v) => `${pgBinaryText(c)} = convert_from(decode('${hex(v)}', 'hex'), 'UTF8')`,
  // Case folding runs under the database's default collation (always deterministic), as before, not ASCII-only "C".
  handleFormEquals: (c, v) =>
    `replace(lower(split_part(${pgBinaryText(c)}, '@', 1) COLLATE "default"), '_', '-') COLLATE "C" = ` +
    `convert_from(decode('${hex(v)}', 'hex'), 'UTF8')`,
  contains: (c, v) =>
    `strpos(${pgBinaryText(c)}, convert_from(decode('${hex(v)}', 'hex'), 'UTF8')) > 0`,
  jsonRows: (pairs, from) =>
    `SELECT COALESCE(json_agg(${pgJsonObject(pairs)}), '[]'::json) FROM ${from}`,
  typed: (type, v) => `CAST(convert_from(decode('${hex(v)}', 'hex'), 'UTF8') AS ${type})`,
  introspection: {
    columns:
      "SELECT COALESCE(json_agg(json_build_object('t', c.table_name, 'c', c.column_name, 'ty', c.data_type, " +
      `'len', c.character_maximum_length, 'fill', ${PG_FILL}, 'cls', ${PG_VALUE_CLASS})), '[]'::json) ` +
      'FROM information_schema.columns AS c ' +
      `WHERE c.table_schema = current_schema() AND c.table_name IN (${PG_BASE_TABLES})`,
    primaryKeys: pgConstraintColumns('p', "'t', cl.relname, 'c', a.attname, 'seq', k.seq"),
    foreignKeys: pgConstraintColumns(
      'f',
      "'t', cl.relname, 'k', con.conname, 'seq', k.seq, 'c', a.attname, " +
        "'rt', CASE WHEN rcl.relnamespace = cl.relnamespace THEN rcl.relname::text " +
        "ELSE rns.nspname || '.' || rcl.relname END, 'rc', ra.attname",
    ),
    uniqueKeys:
      "SELECT COALESCE(json_agg(json_build_object('t', cl.relname, 'k', ic.relname, 'seq', k.seq, " +
      "'c', a.attname)), '[]'::json) FROM pg_catalog.pg_index AS i " +
      'JOIN pg_catalog.pg_class AS cl ON cl.oid = i.indrelid JOIN pg_catalog.pg_class AS ic ON ic.oid = i.indexrelid ' +
      'CROSS JOIN LATERAL unnest(CAST(i.indkey AS int2[])) WITH ORDINALITY AS k(attnum, seq) ' +
      'JOIN pg_catalog.pg_attribute AS a ON a.attrelid = i.indrelid AND a.attnum = k.attnum ' +
      'WHERE i.indisunique AND NOT i.indisprimary AND i.indexprs IS NULL AND i.indpred IS NULL ' +
      'AND k.seq <= i.indnkeyatts ' +
      `AND cl.relnamespace = ${PG_CURRENT_NAMESPACE}`,
    rowPolicies:
      "SELECT COALESCE(json_agg(json_build_object('t', tablename, 'name', policyname, 'cmd', cmd, 'q', qual)), " +
      "'[]'::json) FROM pg_policies WHERE schemaname = current_schema()",
  },
}

const MYSQL_BASE_COLUMNS =
  'information_schema.COLUMNS AS c JOIN information_schema.TABLES AS tb ON tb.TABLE_SCHEMA = c.TABLE_SCHEMA ' +
  "AND tb.TABLE_NAME = c.TABLE_NAME WHERE c.TABLE_SCHEMA = DATABASE() AND tb.TABLE_TYPE = 'BASE TABLE'"

/**
 * The column's value class from its catalog type: character data (a charset, not `enum` / `set`), date/time, `enum`,
 * `json`, and the signed / `unsigned` integer types (a signed `tinyint` cannot hold the plant's fresh negative key, so it
 * stays `other`).
 * Residual Heuristic (Debt): MySQL has no boolean storage type, so `TINYINT(1)` is read as `boolean` from its declared
 * display width alone.
 */
const MYSQL_VALUE_CLASS =
  "CASE WHEN c.CHARACTER_SET_NAME IS NOT NULL AND c.DATA_TYPE NOT IN ('enum', 'set') THEN 'text' " +
  "WHEN c.DATA_TYPE IN ('date', 'datetime', 'timestamp') THEN 'temporal' WHEN c.DATA_TYPE = 'enum' THEN 'enum' " +
  "WHEN c.DATA_TYPE = 'json' THEN 'json' WHEN c.COLUMN_TYPE LIKE 'tinyint(1)%' THEN 'boolean' " +
  "WHEN c.DATA_TYPE IN ('tinyint', 'smallint', 'mediumint', 'int', 'bigint') AND c.COLUMN_TYPE LIKE '%unsigned%' " +
  "THEN 'unsigned_int' WHEN c.DATA_TYPE IN ('smallint', 'mediumint', 'int', 'bigint') THEN 'signed_int' ELSE 'other' END"

/**
 * `DbColumnFill`: an `auto_increment`, a VIRTUAL / STORED GENERATED column (or an expression default,
 * `DEFAULT_GENERATED`) is engine-filled; a nullable column defaulting to NULL (MariaDB renders that default as the bare
 * word `NULL`, a string default stays quoted) is nullable; else no default is required and any other default engine-filled.
 */
const MYSQL_FILL =
  "CASE WHEN c.EXTRA LIKE '%auto_increment%' OR c.EXTRA LIKE '%GENERATED%' THEN 'engine_filled' " +
  "WHEN c.IS_NULLABLE = 'YES' AND (c.COLUMN_DEFAULT IS NULL OR c.COLUMN_DEFAULT = 'NULL') THEN 'nullable' " +
  "WHEN c.COLUMN_DEFAULT IS NULL THEN 'required' ELSE 'engine_filled' END"

const MYSQL: Dialect = {
  ident: name => `\`${name.replaceAll('`', '``')}\``,
  text: v => `CONVERT(X'${hex(v)}' USING utf8mb4)`,
  asText: c => `CAST(${c} AS CHAR)`,
  equals: (c, v) => `CAST(CAST(${c} AS CHAR) AS BINARY) = CAST(X'${hex(v)}' AS BINARY)`,
  handleFormEquals: (c, v) =>
    `CAST(REPLACE(LOWER(SUBSTRING_INDEX(CAST(${c} AS CHAR), '@', 1)), '_', '-') AS BINARY) = ` +
    `CAST(X'${hex(v)}' AS BINARY)`,
  contains: (c, v) =>
    `LOCATE(CAST(X'${hex(v)}' AS BINARY), CAST(CAST(${c} AS CHAR) AS BINARY)) > 0`,
  jsonRows: (pairs, from) =>
    `SELECT COALESCE(JSON_ARRAYAGG(JSON_OBJECT(${pairList(pairs)})), JSON_ARRAY()) FROM ${from}`,
  typed: (type, v) => `CAST(CONVERT(X'${hex(v)}' USING utf8mb4) AS ${type})`,
  introspection: {
    columns:
      "SELECT COALESCE(JSON_ARRAYAGG(JSON_OBJECT('t', c.TABLE_NAME, 'c', c.COLUMN_NAME, 'ty', c.DATA_TYPE, " +
      `'len', c.CHARACTER_MAXIMUM_LENGTH, 'fill', ${MYSQL_FILL}, 'cls', ${MYSQL_VALUE_CLASS}` +
      `)), JSON_ARRAY()) FROM ${MYSQL_BASE_COLUMNS}`,
    primaryKeys:
      "SELECT COALESCE(JSON_ARRAYAGG(JSON_OBJECT('t', TABLE_NAME, 'c', COLUMN_NAME, 'seq', ORDINAL_POSITION)), " +
      'JSON_ARRAY()) FROM information_schema.KEY_COLUMN_USAGE ' +
      "WHERE TABLE_SCHEMA = DATABASE() AND CONSTRAINT_NAME = 'PRIMARY'",
    foreignKeys:
      "SELECT COALESCE(JSON_ARRAYAGG(JSON_OBJECT('t', TABLE_NAME, 'k', CONSTRAINT_NAME, 'seq', ORDINAL_POSITION, " +
      "'c', COLUMN_NAME, 'rt', REFERENCED_TABLE_NAME, 'rc', REFERENCED_COLUMN_NAME)), JSON_ARRAY()) " +
      'FROM information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = DATABASE() AND REFERENCED_TABLE_NAME IS NOT NULL',
    uniqueKeys:
      "SELECT COALESCE(JSON_ARRAYAGG(JSON_OBJECT('t', s.TABLE_NAME, 'k', s.INDEX_NAME, 'seq', s.SEQ_IN_INDEX, " +
      "'c', s.COLUMN_NAME)), JSON_ARRAY()) FROM information_schema.STATISTICS AS s " +
      "WHERE s.TABLE_SCHEMA = DATABASE() AND s.NON_UNIQUE = 0 AND s.INDEX_NAME <> 'PRIMARY' " +
      'AND NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS AS x WHERE x.TABLE_SCHEMA = s.TABLE_SCHEMA ' +
      'AND x.TABLE_NAME = s.TABLE_NAME AND x.INDEX_NAME = s.INDEX_NAME AND x.COLUMN_NAME IS NULL)',
    rowPolicies: null,
  },
}

/** Every user table joined to one of its pragma table-valued functions (`pragma_table_info` / `_foreign_key_list`). */
const sqliteCatalog = (pragma: string, alias: string): string =>
  `sqlite_master AS m JOIN ${pragma}(m.name) AS ${alias} ` +
  "WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite\\_%' ESCAPE '\\'"

const SQLITE: Dialect = {
  ident: doubleQuoted,
  text: v => `CAST(X'${hex(v)}' AS TEXT)`,
  asText: c => `CAST(${c} AS TEXT)`,
  equals: (c, v) => `CAST(${c} AS TEXT) = CAST(X'${hex(v)}' AS TEXT) COLLATE BINARY`,
  handleFormEquals: (c, v) => {
    const t = `CAST(${c} AS TEXT)`
    const local = `CASE WHEN instr(${t}, '@') > 0 THEN substr(${t}, 1, instr(${t}, '@') - 1) ELSE ${t} END`
    return `replace(lower(${local}), '_', '-') = CAST(X'${hex(v)}' AS TEXT) COLLATE BINARY`
  },
  contains: (c, v) => `instr(CAST(${c} AS TEXT), CAST(X'${hex(v)}' AS TEXT)) > 0`,
  jsonRows: (pairs, from) =>
    `SELECT json_group_array(json_object(${pairList(pairs)})) FROM ${from}`,
  // No uuid / json storage class: a `CAST(... AS UUID | JSON)` would apply NUMERIC affinity (`'550e...'` -> 550).
  typed: (_type, v) => `CAST(X'${hex(v)}' AS TEXT)`,
  introspection: {
    columns:
      "SELECT json_group_array(json_object('t', m.name, 'c', p.name, 'ty', p.type, " +
      `'len', ${SQLITE_TEXT_LENGTH}, ` +
      `'cls', ${SQLITE_VALUE_CLASS}, 'fill', ${SQLITE_FILL})) ` +
      `FROM ${sqliteCatalog('pragma_table_info', 'p')}`,
    primaryKeys:
      "SELECT json_group_array(json_object('t', m.name, 'c', p.name, 'seq', p.pk)) " +
      `FROM ${sqliteCatalog('pragma_table_info', 'p')} AND p.pk > 0`,
    foreignKeys:
      "SELECT json_group_array(json_object('t', m.name, 'k', CAST(f.id AS TEXT), 'seq', f.seq, 'c', f.\"from\", " +
      `'rt', f."table", 'rc', f."to")) FROM ${sqliteCatalog('pragma_foreign_key_list', 'f')}`,
    uniqueKeys:
      "SELECT json_group_array(json_object('t', m.name, 'k', il.name, 'seq', ii.seqno + 1, 'c', ii.name)) " +
      'FROM sqlite_master AS m JOIN pragma_index_list(m.name) AS il JOIN pragma_index_info(il.name) AS ii ' +
      "WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND il.\"unique\" = 1 " +
      "AND il.partial = 0 AND il.origin <> 'pk' " +
      'AND NOT EXISTS (SELECT 1 FROM pragma_index_info(il.name) AS x WHERE x.name IS NULL)',
    rowPolicies: null,
  },
}

export function dialectOf(engine: DbEngine): Dialect {
  switch (engine) {
    case 'postgres':
      return POSTGRES
    case 'mysql':
    case 'mariadb':
      return MYSQL
    case 'sqlite':
      return SQLITE
    default:
      return assertNever(engine)
  }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled DbPlant engine ${JSON.stringify(value)}`)
}
