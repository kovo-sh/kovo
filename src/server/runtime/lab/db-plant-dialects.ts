/**
 * Engine dialects of the lab DB plant (`layer: runtime`, `db-plant.ts` sibling): identifier quoting, hex-encoded text
 * literals and the catalog introspection SQL per engine. Every value literal is hex-encoded and every identifier is
 * one the catalog returned, quoted per engine, so no caller string is ever spliced into SQL text.
 */
import type { DbCellForm, DbEngine, DbRelation } from './db-plant.ts'

// ---------------------------------------------------------------------------
// Engine dialects
// ---------------------------------------------------------------------------

interface Dialect {
  readonly ident: (name: string) => string
  /**
   * `rel` as the source of a `SELECT` / the target of an `UPDATE` or `DELETE`: its own rows only. A Postgres parent of
   * `INHERITS` children answers for their rows too unless read `ONLY`; a partitioned table holds none of its own.
   */
  readonly readFrom: (rel: DbRelation) => string
  /** `rel` as the target of an `INSERT` (which takes no `ONLY`). */
  readonly insertInto: (rel: DbRelation) => string
  /**
   * The operand every text form / comparison below takes for a column: a `bytes_hex` one as its lowercase hex (its raw
   * bytes are no valid text), any other column as is.
   */
  readonly operand: (column: string, form: DbCellForm) => string
  /** Text literal of `value`, hex-encoded so no byte of it is SQL syntax. */
  readonly text: (value: string) => string
  /** `column` rendered as text (the form `DbRowRef.pk` and readbacks carry). */
  readonly asText: (column: string) => string
  /**
   * `operand` as the text a whole-database digest hashes (`DbPlant.scanDigestRows` alone, never a key or a readback):
   * two cells the engine tells apart never share one. A statically typed column's own text form already is.
   */
  readonly digestCell: (operand: string) => string
  /** Exact (binary) text equality of `column` and `value`. */
  readonly equals: (column: string, value: string) => string
  /** Exact (binary) text equality of `column` and ANY of `values`: one `IN (...)` with `equals`' semantics. */
  readonly inValues: (column: string, values: readonly [string, ...string[]]) => string
  /** Binary (case-sensitive, wildcard-free) containment of `value` anywhere in `column`'s text form. */
  readonly contains: (column: string, value: string) => string
  /**
   * One statement answering a JSON object over `pairs` per matched row, in the framing `rowsOf` reads: one JSON-array cell,
   * or on the MySQL family one line per row (`mysqlRowStream`).
   */
  readonly jsonRows: (pairs: readonly (readonly [string, string])[], from: string) => string
  /** `value` as the engine's own `uuid` / `json` type (the form a column of that value class assigns from). */
  readonly typed: (type: 'UUID' | 'JSON', value: string) => string
  readonly introspection: Introspection
  /** The catalog of an engine release `introspection` cannot run on, and the version telling them apart (null: none). */
  readonly olderCatalog: OlderCatalog | null
}

interface OlderCatalog {
  /** One row whose `version` is the engine's own release text. */
  readonly probe: string
  /** The first release that runs `introspection`: `[major, minor]`. */
  readonly currentSince: readonly [number, number]
  readonly introspection: Introspection
}

interface Introspection {
  /**
   * One row per table column. `t` is the table's graph key; an engine with schemas also renders the `(ns, rel)` pair
   * that addresses it, whether it is partitioned (`part`), and whether the session may not read the column (`denied`).
   */
  readonly columns: string
  readonly primaryKeys: string
  /**
   * One row per foreign-key component. `rt` is the referenced table's graph key; an engine whose foreign keys cross
   * databases also renders whether it is a table of this one (`in`) and its own database (`rns`).
   */
  readonly foreignKeys: string
  /**
   * Key columns of every non-primary, non-partial UNIQUE index / constraint over plain columns (`k` index, `seq` key
   * order): a partial index (`... WHERE deleted_at IS NULL`) constrains only its predicate's rows, never the table.
   */
  readonly uniqueKeys: string
}

const hex = (value: string): string => Buffer.from(value, 'utf8').toString('hex')
const doubleQuoted = (name: string): string => `"${name.replaceAll('"', '""')}"`
const qualified = (ident: (name: string) => string, { schema, name }: DbRelation): string =>
  schema === null ? ident(name) : `${ident(schema)}.${ident(name)}`

/** `Dialect.operand` of an engine with static column types, whose catalog never types a cell by its storage class. */
const typedOperand =
  (hexOf: (column: string) => string) =>
  (column: string, form: DbCellForm): string => {
    switch (form) {
      case 'text':
        return column
      case 'bytes_hex':
        return hexOf(column)
      case 'by_storage_class':
        throw new Error(`lab db plant: ${column} of a typed engine has no per-cell storage class`)
      default:
        return assertNever(form)
    }
  }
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

/**
 * The relations of the graph (`cl` a `pg_class` row, `ns` its namespace): every ordinary or partitioned table of every
 * non-system schema the session may use. A partition is storage of its partitioned parent, which already reads each of
 * its rows, so it is never a table of its own.
 */
const PG_TABLES =
  "cl.relkind IN ('r', 'p') AND NOT cl.relispartition " +
  "AND ns.nspname NOT IN ('pg_catalog', 'information_schema') AND ns.nspname NOT LIKE 'pg\\_%' " +
  "AND has_schema_privilege(ns.oid, 'USAGE')"

/**
 * A table's graph key: its bare name in the session's own schema, else the quoted `schema.table`. A bare name holding a
 * `.` is qualified too, so two relations never share a key.
 */
const pgTableKey = (cl: string, ns: string): string =>
  `CASE WHEN ${ns}.nspname = current_schema() AND strpos(CAST(${cl}.relname AS text), '.') = 0 ` +
  `THEN CAST(${cl}.relname AS text) ELSE quote_ident(${ns}.nspname) || '.' || quote_ident(${cl}.relname) END`

/**
 * Column `a`'s type as `ty`, every domain layer unwrapped to the type it stores: a domain's own length modifier applies
 * where the column declares none, and a `NOT NULL` at any layer (`nn`) binds the column.
 */
const PG_COLUMN_TYPE =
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
const PG_VALUE_CLASS =
  "CASE WHEN ty.typname IN ('int2', 'int4', 'int8') THEN 'signed_int' " +
  "WHEN ty.typname = 'uuid' THEN 'uuid' WHEN ty.typname IN ('json', 'jsonb') THEN 'json' " +
  "ELSE CASE ty.typcategory WHEN 'S' THEN 'text' WHEN 'D' THEN 'temporal' WHEN 'B' THEN 'boolean' " +
  "WHEN 'E' THEN 'enum' ELSE 'other' END END"

/** Declared character length: only `bpchar` / `varchar` carry one in `typmod` (plus the 4-byte varlena header). */
const PG_LENGTH =
  "CASE WHEN ty.typname IN ('bpchar', 'varchar') AND ty.typmod <> -1 THEN ty.typmod - 4 ELSE NULL END"

/**
 * `DbColumnFill`: a default, an identity or a GENERATED ALWAYS column (its expression is a `pg_attrdef` default too) is
 * engine-filled (naming a generated column is an engine error); else NOT NULL is required.
 */
const PG_FILL =
  "CASE WHEN a.atthasdef OR a.attidentity <> '' THEN 'engine_filled' WHEN ty.nn THEN 'required' ELSE 'nullable' END"

/**
 * Key columns of every `contype` constraint, read from `pg_constraint` by table OID (`conrelid`) and key position
 * (`conkey` / `confkey` ordinality): constraint NAMES are only unique per table in Postgres, so a name join over
 * `information_schema` multiplies same-named constraints of two tables into phantom composite keys, and drops a foreign
 * key whose referenced unique index carries no constraint. Both ends render as graph keys (`pgTableKey`), so a foreign
 * key resolves within and across schemas and never aliases a same-named table of another one.
 * A foreign key to a partitioned table also stores one clone row per referenced partition under the SAME `conrelid`
 * (`conparentid` = the referencing table's own constraint): those clones are skipped, the parent row carries the key.
 */
const pgConstraintColumns = (contype: 'p' | 'f', object: string): string =>
  `SELECT COALESCE(json_agg(json_build_object(${object})), '[]'::json) ` +
  'FROM pg_catalog.pg_constraint AS con JOIN pg_catalog.pg_class AS cl ON cl.oid = con.conrelid ' +
  'JOIN pg_catalog.pg_namespace AS ns ON ns.oid = cl.relnamespace ' +
  (contype === 'f'
    ? 'JOIN pg_catalog.pg_class AS rcl ON rcl.oid = con.confrelid ' +
      'JOIN pg_catalog.pg_namespace AS rns ON rns.oid = rcl.relnamespace ' +
      'CROSS JOIN LATERAL unnest(con.conkey, con.confkey) WITH ORDINALITY AS k(attnum, refattnum, seq) ' +
      'JOIN pg_catalog.pg_attribute AS ra ON ra.attrelid = con.confrelid AND ra.attnum = k.refattnum '
    : 'CROSS JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS k(attnum, seq) ') +
  'JOIN pg_catalog.pg_attribute AS a ON a.attrelid = con.conrelid AND a.attnum = k.attnum ' +
  `WHERE con.contype = '${contype}' AND ${PG_TABLES}` +
  (contype === 'f'
    ? ' AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint AS pc ' +
      'WHERE pc.oid = con.conparentid AND pc.conrelid = con.conrelid)'
    : '')

/**
 * `column`'s text form under the explicit binary `"C"` collation, so a comparison never takes the column's own one: a
 * `citext` / ICU (possibly nondeterministic, case-insensitive) collation would widen `=` past binary equality, and
 * `strpos` refuses a nondeterministic collation outright.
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
  readFrom: rel =>
    rel.kind === 'partitioned'
      ? qualified(doubleQuoted, rel)
      : `ONLY ${qualified(doubleQuoted, rel)}`,
  insertInto: rel => qualified(doubleQuoted, rel),
  operand: typedOperand(c => `encode(${c}, 'hex')`),
  text: v => `convert_from(decode('${hex(v)}', 'hex'), 'UTF8')`,
  asText: c => `CAST(${c} AS text)`,
  digestCell: c => `CAST(${c} AS text)`,
  equals: (c, v) => `${pgBinaryText(c)} = convert_from(decode('${hex(v)}', 'hex'), 'UTF8')`,
  inValues: (c, vs) =>
    `${pgBinaryText(c)} IN (${vs.map(v => `convert_from(decode('${hex(v)}', 'hex'), 'UTF8')`).join(', ')})`,
  contains: (c, v) =>
    `strpos(${pgBinaryText(c)}, convert_from(decode('${hex(v)}', 'hex'), 'UTF8')) > 0`,
  jsonRows: (pairs, from) =>
    `SELECT COALESCE(json_agg(${pgJsonObject(pairs)}), '[]'::json) FROM ${from}`,
  typed: (type, v) => `CAST(convert_from(decode('${hex(v)}', 'hex'), 'UTF8') AS ${type})`,
  introspection: {
    columns:
      'SELECT COALESCE(json_agg(json_build_object(' +
      `'t', ${pgTableKey('cl', 'ns')}, 'ns', ns.nspname, 'rel', cl.relname, ` +
      "'part', CASE WHEN cl.relkind = 'p' THEN 1 ELSE 0 END, " +
      "'denied', CASE WHEN has_column_privilege(cl.oid, a.attnum, 'SELECT') THEN 0 ELSE 1 END, " +
      "'c', a.attname, 'ty', format_type(ty.oid, NULL), 'bin', CASE WHEN ty.typname = 'bytea' THEN 1 ELSE 0 END, " +
      `'len', ${PG_LENGTH}, 'fill', ${PG_FILL}, 'cls', ${PG_VALUE_CLASS})), '[]'::json) ` +
      'FROM pg_catalog.pg_attribute AS a JOIN pg_catalog.pg_class AS cl ON cl.oid = a.attrelid ' +
      'JOIN pg_catalog.pg_namespace AS ns ON ns.oid = cl.relnamespace ' +
      `CROSS JOIN ${PG_COLUMN_TYPE} WHERE a.attnum > 0 AND NOT a.attisdropped AND ${PG_TABLES}`,
    primaryKeys: pgConstraintColumns(
      'p',
      `'t', ${pgTableKey('cl', 'ns')}, 'c', a.attname, 'seq', k.seq`,
    ),
    foreignKeys: pgConstraintColumns(
      'f',
      `'t', ${pgTableKey('cl', 'ns')}, 'k', con.conname, 'seq', k.seq, 'c', a.attname, ` +
        `'rt', ${pgTableKey('rcl', 'rns')}, 'rc', ra.attname`,
    ),
    uniqueKeys:
      'SELECT COALESCE(json_agg(json_build_object(' +
      `'t', ${pgTableKey('cl', 'ns')}, 'k', ic.relname, 'seq', k.seq, ` +
      "'c', a.attname)), '[]'::json) FROM pg_catalog.pg_index AS i " +
      'JOIN pg_catalog.pg_class AS cl ON cl.oid = i.indrelid JOIN pg_catalog.pg_class AS ic ON ic.oid = i.indexrelid ' +
      'JOIN pg_catalog.pg_namespace AS ns ON ns.oid = cl.relnamespace ' +
      'CROSS JOIN LATERAL unnest(CAST(i.indkey AS int2[])) WITH ORDINALITY AS k(attnum, seq) ' +
      'JOIN pg_catalog.pg_attribute AS a ON a.attrelid = i.indrelid AND a.attnum = k.attnum ' +
      'WHERE i.indisunique AND NOT i.indisprimary AND i.indexprs IS NULL AND i.indpred IS NULL ' +
      'AND k.seq <= i.indnkeyatts ' +
      `AND ${PG_TABLES}`,
  },
  olderCatalog: null,
}

/** The one key of a row stream's count row; no payload row has it. */
export const ROW_COUNT_KEY = '__kovo_rows'

/**
 * One MySQL-family statement answering `object` on a line of its own per row of `source` (the text after `FROM`), plus
 * one `ROW_COUNT_KEY` line holding how many rows that was, so a cut stream never reads as fewer rows (`rowsOf`). Never one
 * aggregated cell: MariaDB cuts `JSON_ARRAYAGG` at `group_concat_max_len` (1 MiB by default), and MySQL answers NULL for
 * one over `max_allowed_packet`.
 *   - `source` is spelled twice, not named by a `WITH`: MySQL 5.7 has no common table expressions. Both reads belong to
 *     one statement, so they see the same rows.
 *   - The never-taken `REPEAT` types the count cell as long text. MariaDB fits every `UNION ALL` row to the declared
 *     width of its column and sizes a `JSON_OBJECT` without its escapes, so a short text full of quotes would be cut.
 */
export const mysqlRowStream = (object: string, source: string): string =>
  `SELECT ${object} FROM ${source} UNION ALL ` +
  `SELECT COALESCE(JSON_OBJECT('${ROW_COUNT_KEY}', COUNT(*)), REPEAT(' ', 4294967295)) FROM ${source}`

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

/** Whether the column holds raw bytes: `CAST(... AS CHAR)` of one errors, yields NULL or loses bytes to `?`. */
const MYSQL_BINARY =
  "CASE WHEN c.DATA_TYPE IN ('binary', 'varbinary', 'tinyblob', 'blob', 'mediumblob', 'longblob') THEN 1 ELSE 0 END"

const backQuoted = (name: string): string => `\`${name.replaceAll('`', '``')}\``

const MYSQL: Dialect = {
  ident: backQuoted,
  readFrom: rel => qualified(backQuoted, rel),
  insertInto: rel => qualified(backQuoted, rel),
  operand: typedOperand(c => `LOWER(HEX(${c}))`),
  text: v => `CONVERT(X'${hex(v)}' USING utf8mb4)`,
  asText: c => `CAST(${c} AS CHAR)`,
  digestCell: c => `CAST(${c} AS CHAR)`,
  equals: (c, v) => `CAST(CAST(${c} AS CHAR) AS BINARY) = CAST(X'${hex(v)}' AS BINARY)`,
  inValues: (c, vs) =>
    `CAST(CAST(${c} AS CHAR) AS BINARY) IN (${vs.map(v => `CAST(X'${hex(v)}' AS BINARY)`).join(', ')})`,
  contains: (c, v) =>
    `LOCATE(CAST(X'${hex(v)}' AS BINARY), CAST(CAST(${c} AS CHAR) AS BINARY)) > 0`,
  jsonRows: (pairs, from) => mysqlRowStream(`JSON_OBJECT(${pairList(pairs)})`, from),
  typed: (type, v) => `CAST(CONVERT(X'${hex(v)}' USING utf8mb4) AS ${type})`,
  introspection: {
    columns: mysqlRowStream(
      "JSON_OBJECT('t', c.TABLE_NAME, 'c', c.COLUMN_NAME, 'ty', c.DATA_TYPE, 'len', c.CHARACTER_MAXIMUM_LENGTH, " +
        `'bin', ${MYSQL_BINARY}, 'fill', ${MYSQL_FILL}, 'cls', ${MYSQL_VALUE_CLASS})`,
      MYSQL_BASE_COLUMNS,
    ),
    primaryKeys: mysqlRowStream(
      "JSON_OBJECT('t', TABLE_NAME, 'c', COLUMN_NAME, 'seq', ORDINAL_POSITION)",
      "information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = DATABASE() AND CONSTRAINT_NAME = 'PRIMARY'",
    ),
    // The server compares the two schema names itself, under its own `lower_case_table_names` collation.
    foreignKeys: mysqlRowStream(
      "JSON_OBJECT('t', TABLE_NAME, 'k', CONSTRAINT_NAME, 'seq', ORDINAL_POSITION, " +
        "'c', COLUMN_NAME, 'in', CASE WHEN REFERENCED_TABLE_SCHEMA = TABLE_SCHEMA THEN 1 ELSE 0 END, " +
        "'rns', REFERENCED_TABLE_SCHEMA, 'rt', REFERENCED_TABLE_NAME, 'rc', REFERENCED_COLUMN_NAME)",
      'information_schema.KEY_COLUMN_USAGE WHERE TABLE_SCHEMA = DATABASE() AND REFERENCED_TABLE_NAME IS NOT NULL',
    ),
    uniqueKeys: mysqlRowStream(
      "JSON_OBJECT('t', s.TABLE_NAME, 'k', s.INDEX_NAME, 'seq', s.SEQ_IN_INDEX, 'c', s.COLUMN_NAME)",
      'information_schema.STATISTICS AS s ' +
        "WHERE s.TABLE_SCHEMA = DATABASE() AND s.NON_UNIQUE = 0 AND s.INDEX_NAME <> 'PRIMARY' " +
        'AND NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS AS x WHERE x.TABLE_SCHEMA = s.TABLE_SCHEMA ' +
        'AND x.TABLE_NAME = s.TABLE_NAME AND x.INDEX_NAME = s.INDEX_NAME AND x.COLUMN_NAME IS NULL)',
    ),
  },
  olderCatalog: null,
}

/**
 * The app's own tables of the main database as `m`, from the engine's table list: a virtual table (an FTS index) and
 * the shadow tables backing it are index storage the engine types itself, never read as rows of their own.
 */
const SQLITE_TABLES = {
  from: 'pragma_table_list AS m',
  where: "m.schema = 'main' AND m.type = 'table' AND m.name NOT LIKE 'sqlite\\_%' ESCAPE '\\'",
}

/** SQLite before 3.37 has no `pragma_table_list`: `sqlite_master` tells a virtual table (no b-tree) but no shadow one. */
const SQLITE_TABLES_PRE_3_37 = {
  from: 'sqlite_master AS m',
  where: "m.type = 'table' AND m.rootpage > 0 AND m.name NOT LIKE 'sqlite\\_%' ESCAPE '\\'",
}

/**
 * The catalog reads over `tables`. `CROSS JOIN` pins the join order: a table is filtered before its pragma runs, since
 * `pragma_table_info` of a virtual table whose module the client lacks fails the whole read.
 */
function sqliteIntrospection(tables: { readonly from: string; readonly where: string }) {
  const catalog = (pragma: string, alias: string): string =>
    `${tables.from} CROSS JOIN ${pragma}(m.name) AS ${alias} WHERE ${tables.where}`
  return {
    columns:
      "SELECT json_group_array(json_object('t', m.name, 'c', p.name, 'ty', p.type, " +
      `'len', ${SQLITE_TEXT_LENGTH}, ` +
      `'cls', ${SQLITE_VALUE_CLASS}, 'fill', ${SQLITE_FILL})) ` +
      `FROM ${catalog('pragma_table_info', 'p')}`,
    primaryKeys:
      "SELECT json_group_array(json_object('t', m.name, 'c', p.name, 'seq', p.pk)) " +
      `FROM ${catalog('pragma_table_info', 'p')} AND p.pk > 0`,
    foreignKeys:
      "SELECT json_group_array(json_object('t', m.name, 'k', CAST(f.id AS TEXT), 'seq', f.seq, 'c', f.\"from\", " +
      `'rt', f."table", 'rc', f."to")) FROM ${catalog('pragma_foreign_key_list', 'f')}`,
    uniqueKeys:
      "SELECT json_group_array(json_object('t', m.name, 'k', il.name, 'seq', ii.seqno + 1, 'c', ii.name)) " +
      `FROM ${tables.from} CROSS JOIN pragma_index_list(m.name) AS il CROSS JOIN pragma_index_info(il.name) AS ii ` +
      `WHERE ${tables.where} AND il."unique" = 1 AND il.partial = 0 AND il.origin <> 'pk' ` +
      'AND NOT EXISTS (SELECT 1 FROM pragma_index_info(il.name) AS x WHERE x.name IS NULL)',
  } satisfies Introspection
}

/**
 * A cell's text form by its own storage class (a column of any declared type stores a BLOB): a BLOB is its lowercase
 * hex, since `CAST(... AS TEXT)` of raw bytes is cut at a NUL and is no valid UTF-8.
 */
const sqliteText = (c: string): string =>
  `CASE WHEN typeof(${c}) = 'blob' THEN lower(hex(${c})) ELSE CAST(${c} AS TEXT) END`

/**
 * A cell under its own storage class, losslessly: a TEXT / BLOB as the hex of its bytes (a NUL or invalid UTF-8 kept), a
 * number as the literal that reads back equal (`CAST(... AS TEXT)` rounds a REAL). So `X'00FF'` is never `'00ff'`, nor
 * the integer `1` the text `'1'`.
 */
const sqliteDigestCell = (c: string): string =>
  `CASE typeof(${c}) WHEN 'null' THEN NULL WHEN 'integer' THEN 'integer:' || quote(${c}) ` +
  `WHEN 'real' THEN 'real:' || quote(${c}) ELSE typeof(${c}) || ':' || hex(${c}) END`

const SQLITE: Dialect = {
  ident: doubleQuoted,
  readFrom: rel => qualified(doubleQuoted, rel),
  insertInto: rel => qualified(doubleQuoted, rel),
  operand: c => c,
  text: v => `CAST(X'${hex(v)}' AS TEXT)`,
  asText: sqliteText,
  digestCell: sqliteDigestCell,
  equals: (c, v) => `${sqliteText(c)} = CAST(X'${hex(v)}' AS TEXT) COLLATE BINARY`,
  // The left operand's collation governs `IN`: `COLLATE BINARY` there overrides a `NOCASE` column (as `equals` does).
  inValues: (c, vs) =>
    `(${sqliteText(c)}) COLLATE BINARY IN (${vs.map(v => `CAST(X'${hex(v)}' AS TEXT)`).join(', ')})`,
  contains: (c, v) => `instr(${sqliteText(c)}, CAST(X'${hex(v)}' AS TEXT)) > 0`,
  jsonRows: (pairs, from) =>
    `SELECT json_group_array(json_object(${pairList(pairs)})) FROM ${from}`,
  // No uuid / json storage class: a `CAST(... AS UUID | JSON)` would apply NUMERIC affinity (`'550e...'` -> 550).
  typed: (_type, v) => `CAST(X'${hex(v)}' AS TEXT)`,
  introspection: sqliteIntrospection(SQLITE_TABLES),
  olderCatalog: {
    probe: "SELECT json_group_array(json_object('version', sqlite_version()))",
    currentSince: [3, 37],
    introspection: sqliteIntrospection(SQLITE_TABLES_PRE_3_37),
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
