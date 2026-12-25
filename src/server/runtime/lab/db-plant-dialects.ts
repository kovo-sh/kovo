/**
 * Engine dialects of the lab DB plant (`layer: runtime`, `db-plant.ts` sibling): identifier quoting and hex-encoded text
 * literals per engine (catalog reads and row framing are the drivers', `db-engine/driver.ts`). Every value literal is
 * hex-encoded and every identifier is one the catalog returned, quoted per engine, so no caller string is ever spliced
 * into SQL text.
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
  /** `value` as the engine's own `uuid` / `json` type (the form a column of that value class assigns from). */
  readonly typed: (type: 'UUID' | 'JSON', value: string) => string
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

/**
 * `column`'s text form under the explicit binary `"C"` collation, so a comparison never takes the column's own one: a
 * `citext` / ICU (possibly nondeterministic, case-insensitive) collation would widen `=` past binary equality, and
 * `strpos` refuses a nondeterministic collation outright.
 */
const pgBinaryText = (column: string): string => `CAST(${column} AS text) COLLATE "C"`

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
  typed: (type, v) => `CAST(convert_from(decode('${hex(v)}', 'hex'), 'UTF8') AS ${type})`,
}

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
  typed: (type, v) => `CAST(CONVERT(X'${hex(v)}' USING utf8mb4) AS ${type})`,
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
  // No uuid / json storage class: a `CAST(... AS UUID | JSON)` would apply NUMERIC affinity (`'550e...'` -> 550).
  typed: (_type, v) => `CAST(X'${hex(v)}' AS TEXT)`,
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
