/**
 * Lab DB sequence floors (`layer: runtime`, `db-plant.ts` sibling). A freshly seeded lab allocates 1-2 digit integer
 * keys (`/edit/1/`, `{"pk": 10}`), and such a value already occurs in the warmup bytes (`http/1.1`, `10px`, `id=1`), so
 * a fresh record's key can never be told apart from bytes seen before it. Right after introspection the plant raises
 * every engine-allocated integer key counter of the lab DB to a high-entropy floor: Postgres sequences (`setval`),
 * MySQL / MariaDB `AUTO_INCREMENT`, and SQLite `sqlite_sequence` rows of `AUTOINCREMENT` tables.
 *
 * Custody rules:
 *   - Upward only: an existing row's key is never written, and a counter whose next value (or its key column's
 *     `MAX + 1`) already reaches its floor is left as is. A raised counter lands on `max(floor, MAX(key) + headroom)`.
 *   - Each counter's floor is `base + rank * stride` (rank in sorted counter order), so fresh keys of two tables never
 *     coincide; a floor past the counter's own type range or the signed 32-bit range is skipped, never wrapped.
 *   - Postgres raises are guarded by the sequence's own `last_value` / `is_called`, SQLite's by `seq`; a MySQL counter
 *     read from a stale `information_schema` statistics cache may at most move between two floors above `MAX(key)`
 *     (`ALTER TABLE ... AUTO_INCREMENT` never goes below `MAX(key) + 1`), so no fresh key can ever collide.
 *   - Every counter is a catalog row (identifiers quoted per engine, Postgres sequences addressed by OID); a refused
 *     statement (privileges, lock) or an unreadable catalog is a typed per-counter skip, never a failed plant.
 */
import { randomInt } from 'node:crypto'
import {
  DB_PLANT_READ_MAX_COMPOUND_TERMS,
  DB_PLANT_READ_SQL_MAX_BYTES,
} from '../../core/budgets/run-safety-budgets-lab.ts'
import { type dialectOf, mysqlRowStream } from './db-plant-dialects.ts'
import type { DbEngine, DbSchemaGraph } from './db-plant.ts'
import {
  DbPlantProtocolError,
  type JsonRow,
  nullableStr,
  num,
  sourceCopies,
  str,
} from './db-plant-reads.ts'

type Dialect = ReturnType<typeof dialectOf>

/** Highest value a fresh key may take: one below the signed 32-bit maximum (`int4` / `SERIAL` / `INT` stay safe). */
// kovo-cap: physical:SIGNED_INT32_KEY_RANGE (largest key an int4 / INT column stores)
const SEQUENCE_FLOOR_KEY_CEILING = 2n ** 31n - 2n
/** The random floor base range: 7-digit keys that cannot coincide with short warmup tokens. */
const FLOOR_BASE_LOW = 4_100_000
const FLOOR_BASE_HIGH = 8_900_000
/** Distance between two counters' floors (a prime, so fresh keys of distinct tables never share a floor). */
const FLOOR_RANK_STRIDE = 10_007n
/** Gap kept above a key column's current `MAX` when that already exceeds the counter's floor. */
const KEY_MAX_HEADROOM = 1_000n

/** One run's floor base: a uniformly random 7-digit integer in `[4100000, 8900000]`. */
export function randomSequenceFloorBase(): number {
  return randomInt(FLOOR_BASE_LOW, FLOOR_BASE_HIGH + 1)
}

type SequenceSkipReason =
  /** The floor lies past the counter's own type range (or the signed 32-bit range): raising it would overflow. */
  | 'above_type_ceiling'
  /** A descending sequence: its next value is never raised. */
  | 'not_ascending'
  /** The engine refused the raising statement (privileges, lock, read-only object). */
  | 'bump_rejected'
  /** The key column's `MAX` is not an integer: the counter's headroom is unknown. */
  | 'key_max_unreadable'
  /** A SQLite `INTEGER PRIMARY KEY` table with no `sqlite_sequence` row: its next rowid has no upward-only lever. */
  | 'sqlite_rowid_untracked'
  /** The counter catalog (or its key maxima) could not be read: no counter of this database was raised. */
  | 'catalog_unreadable'

interface SequenceSkip {
  readonly sequence: string
  readonly reason: SequenceSkipReason
  readonly detail: string | null
}

export interface SequenceFloorReport {
  readonly floorBase: number
  readonly sequencesBumped: number
  /** Counters whose next value already reached their floor (left untouched). */
  readonly sequencesAtFloor: number
  readonly skipped: readonly SequenceSkip[]
}

/** The plant port's I/O the floor raise runs through (reads `-readonly` on SQLite, writes fail-stop). */
interface SequenceFloorIo {
  readonly engine: DbEngine
  readonly d: Dialect
  readonly graph: DbSchemaGraph
  readonly query: (sql: string, what: string, signal: AbortSignal) => Promise<JsonRow[]>
  readonly write: (statements: readonly string[], signal: AbortSignal) => Promise<void>
}

/** One engine-allocated integer key counter, as its catalog row describes it. */
interface Counter {
  readonly sequence: string
  /** The value the engine allocates next. */
  readonly next: bigint
  /** The highest value the counter (and its column type) may hold. */
  readonly ceiling: bigint
  readonly ascending: boolean
  /** The quoted relation and key column whose `MAX` bounds the counter from below (null: not tied to a column). */
  readonly keyColumn: { readonly from: string; readonly column: string } | null
  /** The statement making `target` the next allocated value. */
  readonly raiseTo: (target: bigint) => string
}

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

// @syntactic-regex: wire-grammar SQL base-10 integer literal as the engine renders it — not a semantic classifier.
const INTEGER_TEXT = /^-?\d+$/

function intText(row: JsonRow, key: string, what: string): bigint {
  const v = str(row, key, what)
  if (!INTEGER_TEXT.test(v)) throw new DbPlantProtocolError(`${what}.${key}: expected integer text`)
  return BigInt(v)
}

const nullableIntText = (row: JsonRow, key: string, what: string): bigint | null =>
  row[key] === null ? null : intText(row, key, what)

const bigMax = (a: bigint, b: bigint): bigint => (a > b ? a : b)
const bigMin = (a: bigint, b: bigint): bigint => (a < b ? a : b)

// ------------------------------------------------------------------------------------------------ catalogs

/**
 * Every sequence of the server's non-system schemas with its state (`pg_sequences`, text so int8 stays exact) and
 * the column owning it (`pg_depend`: `a` SERIAL / OWNED BY, `i` identity).
 */
const PG_SEQUENCE_CATALOG =
  "SELECT COALESCE(json_agg(json_build_object('ns', sn.nspname, 's', s.relname, 'oid', CAST(s.oid AS text), " +
  "'last', CAST(ps.last_value AS text), 'start', CAST(ps.start_value AS text), 'max', CAST(ps.max_value AS text), " +
  "'inc', CAST(ps.increment_by AS text), 'tns', tn.nspname, 't', t.relname, 'c', a.attname)), '[]'::json) " +
  'FROM pg_catalog.pg_class AS s JOIN pg_catalog.pg_namespace AS sn ON sn.oid = s.relnamespace ' +
  'JOIN pg_catalog.pg_sequences AS ps ON ps.schemaname = sn.nspname AND ps.sequencename = s.relname ' +
  "LEFT JOIN pg_catalog.pg_depend AS dep ON dep.classid = 'pg_catalog.pg_class'::regclass AND dep.objid = s.oid " +
  "AND dep.refclassid = 'pg_catalog.pg_class'::regclass AND dep.deptype IN ('a', 'i') " +
  'LEFT JOIN pg_catalog.pg_class AS t ON t.oid = dep.refobjid ' +
  'LEFT JOIN pg_catalog.pg_namespace AS tn ON tn.oid = t.relnamespace ' +
  'LEFT JOIN pg_catalog.pg_attribute AS a ON a.attrelid = dep.refobjid AND a.attnum = dep.refobjsubid ' +
  "WHERE s.relkind = 'S' AND sn.nspname NOT IN ('pg_catalog', 'information_schema') " +
  "AND sn.nspname NOT LIKE 'pg\\_%'"

/** Every `AUTO_INCREMENT` column of the database's base tables, its counter and its integer type's byte width. */
const MYSQL_AUTO_INCREMENT_CATALOG = mysqlRowStream(
  "JSON_OBJECT('t', tb.TABLE_NAME, 'ai', CAST(tb.AUTO_INCREMENT AS CHAR), " +
    "'c', c.COLUMN_NAME, 'w', CASE c.DATA_TYPE WHEN 'tinyint' THEN 1 WHEN 'smallint' THEN 2 " +
    "WHEN 'mediumint' THEN 3 WHEN 'int' THEN 4 WHEN 'bigint' THEN 8 ELSE 0 END, " +
    "'u', c.COLUMN_TYPE LIKE '%unsigned%')",
  'information_schema.TABLES AS tb JOIN information_schema.COLUMNS AS c ' +
    'ON c.TABLE_SCHEMA = tb.TABLE_SCHEMA AND c.TABLE_NAME = tb.TABLE_NAME ' +
    "WHERE tb.TABLE_SCHEMA = DATABASE() AND tb.TABLE_TYPE = 'BASE TABLE' AND c.EXTRA LIKE '%auto_increment%'",
)

/** Whether the file holds `sqlite_sequence` (created with its first `AUTOINCREMENT` table; unreadable before that). */
const SQLITE_SEQUENCE_PRESENT =
  "SELECT json_group_array(json_object('n', name)) FROM sqlite_master " +
  "WHERE type = 'table' AND name = 'sqlite_sequence'"

/** Every `sqlite_sequence` row of a live table (an `AUTOINCREMENT` table's largest key ever allocated). */
const SQLITE_SEQUENCE_ROWS =
  "SELECT json_group_array(json_object('t', s.name, 'seq', CAST(s.seq AS TEXT))) FROM sqlite_sequence AS s " +
  "JOIN sqlite_master AS m ON m.type = 'table' AND m.name = s.name"

async function postgresCounters(io: SequenceFloorIo, signal: AbortSignal): Promise<Counter[]> {
  const { d } = io
  return (await io.query(PG_SEQUENCE_CATALOG, 'sequences', signal)).map(r => {
    const oid = intText(r, 'oid', 'sequences')
    const inc = intText(r, 'inc', 'sequences')
    const last = nullableIntText(r, 'last', 'sequences')
    const table = nullableStr(r, 't', 'sequences')
    const column = nullableStr(r, 'c', 'sequences')
    const tableSchema = nullableStr(r, 'tns', 'sequences')
    return {
      sequence: `${str(r, 'ns', 'sequences')}.${str(r, 's', 'sequences')}`,
      next: last === null ? intText(r, 'start', 'sequences') : last + inc,
      ceiling: intText(r, 'max', 'sequences'),
      ascending: inc > 0n,
      keyColumn:
        table === null || column === null || tableSchema === null
          ? null
          : { from: `${d.ident(tableSchema)}.${d.ident(table)}`, column: d.ident(column) },
      // Guarded by the sequence's own state, so a stale catalog read never lowers it (`is_called`: next = last + inc).
      raiseTo: target =>
        `SELECT setval(CAST(${oid} AS oid)::regclass, ${target}, false) ` +
        `FROM ${d.ident(str(r, 'ns', 'sequences'))}.${d.ident(str(r, 's', 'sequences'))} ` +
        `WHERE last_value < ${target} - CASE WHEN is_called THEN ${inc} ELSE 0 END`,
    }
  })
}

async function mysqlCounters(io: SequenceFloorIo, signal: AbortSignal): Promise<Counter[]> {
  const { d } = io
  return (await io.query(MYSQL_AUTO_INCREMENT_CATALOG, 'auto_increment', signal)).map(r => {
    const table = str(r, 't', 'auto_increment')
    const width = BigInt(num(r, 'w', 'auto_increment'))
    const unsigned = r['u'] === true || r['u'] === 1
    const bits = 8n * width - (unsigned ? 0n : 1n)
    return {
      sequence: table,
      next: nullableIntText(r, 'ai', 'auto_increment') ?? 1n,
      ceiling: width === 0n ? 0n : 2n ** bits - 1n,
      ascending: true,
      keyColumn: { from: d.ident(table), column: d.ident(str(r, 'c', 'auto_increment')) },
      raiseTo: target => `ALTER TABLE ${d.ident(table)} AUTO_INCREMENT = ${target}`,
    }
  })
}

/** SQLite counters, plus the rowid-alias tables no `sqlite_sequence` row tracks (reported, never raised). */
async function sqliteCounters(
  io: SequenceFloorIo,
  signal: AbortSignal,
): Promise<{ counters: Counter[]; untracked: SequenceSkip[] }> {
  const { d, graph } = io
  const present = (await io.query(SQLITE_SEQUENCE_PRESENT, 'sqlite_sequence', signal)).length > 0
  const rows = present ? await io.query(SQLITE_SEQUENCE_ROWS, 'sqlite_sequence', signal) : []
  const counters = rows.map((r): Counter => {
    const table = str(r, 't', 'sqlite_sequence')
    const pk = graph.tables.get(table)?.primaryKey ?? []
    return {
      sequence: table,
      next: intText(r, 'seq', 'sqlite_sequence') + 1n,
      ceiling: 2n ** 63n - 1n,
      ascending: true,
      keyColumn: pk.length === 1 ? { from: d.ident(table), column: d.ident(pk[0]!) } : null,
      // `seq` is the largest key handed out: the next AUTOINCREMENT key is `seq + 1`.
      raiseTo: target =>
        `UPDATE sqlite_sequence SET seq = ${target - 1n} ` +
        `WHERE name = ${d.text(table)} AND seq < ${target - 1n}`,
    }
  })
  const tracked = new Set(counters.map(c => c.sequence))
  const untracked: SequenceSkip[] = []
  for (const [table, schema] of [...graph.tables].sort(([a], [b]) => a.localeCompare(b))) {
    const [pk, ...rest] = schema.primaryKey
    // The SQLite rowid alias: a single-column key declared exactly `INTEGER`.
    const rowidAlias =
      pk !== undefined &&
      rest.length === 0 &&
      schema.columns.get(pk)?.declaredType.toUpperCase() === 'INTEGER'
    if (rowidAlias && !tracked.has(table))
      untracked.push({ sequence: table, reason: 'sqlite_rowid_untracked', detail: null })
  }
  return { counters, untracked }
}

async function countersOf(
  io: SequenceFloorIo,
  signal: AbortSignal,
): Promise<{ counters: Counter[]; untracked: SequenceSkip[] }> {
  switch (io.engine) {
    case 'postgres':
      return { counters: await postgresCounters(io, signal), untracked: [] }
    case 'mysql':
    case 'mariadb':
      return { counters: await mysqlCounters(io, signal), untracked: [] }
    case 'sqlite':
      return sqliteCounters(io, signal)
    default:
      return assertNever(io.engine)
  }
}

// ------------------------------------------------------------------------------------------------ key maxima

/**
 * Statements packed greedily, in order, under the compound-term and argv-byte ceilings of one engine exec whose SQL
 * spells every part `copies` times.
 */
function packUnderCeilings(
  parts: readonly string[],
  joiner: string,
  overhead: number,
  copies: number,
): string[][] {
  const packs: string[][] = []
  let open: string[] = []
  let bytes = overhead
  for (const part of parts) {
    const size = copies * (Buffer.byteLength(part, 'utf8') + Buffer.byteLength(joiner, 'utf8'))
    if (
      open.length > 0 &&
      (open.length >= DB_PLANT_READ_MAX_COMPOUND_TERMS ||
        bytes + size > DB_PLANT_READ_SQL_MAX_BYTES)
    ) {
      packs.push(open)
      open = []
      bytes = overhead
    }
    if (bytes + size > DB_PLANT_READ_SQL_MAX_BYTES)
      throw new Error(
        `lab db plant: one sequence-floor statement is ${size} bytes, over the ${DB_PLANT_READ_SQL_MAX_BYTES}-byte ` +
          'engine argv ceiling (DB_PLANT_READ_SQL_MAX_BYTES)',
      )
    open.push(part)
    bytes += size
  }
  if (open.length > 0) packs.push(open)
  return packs
}

type KeyMax = { readonly kind: 'max'; readonly value: bigint } | { readonly kind: 'unreadable' }

/** `MAX` of every counter's key column (an empty table reads 0), in as few batched reads as the ceilings allow. */
async function readKeyMaxes(
  io: SequenceFloorIo,
  counters: readonly Counter[],
  signal: AbortSignal,
): Promise<KeyMax[]> {
  const { d } = io
  const out: KeyMax[] = counters.map(() => ({ kind: 'max', value: 0n }))
  const tied = counters.flatMap((c, i) => (c.keyColumn === null ? [] : [{ i, key: c.keyColumn }]))
  const branches = tied.map(
    ({ i, key }) =>
      `SELECT ${i} AS ${d.ident('q')}, ${d.asText(`MAX(${key.column})`)} AS ${d.ident('m')} FROM ${key.from}`,
  )
  const pairs = [['q', `b.${d.ident('q')}`] as const, ['m', `b.${d.ident('m')}`] as const]
  const wrap = (parts: readonly string[]): string =>
    d.jsonRows(pairs, `(${parts.join(' UNION ALL ')}) AS b`)
  for (const pack of packUnderCeilings(
    branches,
    ' UNION ALL ',
    Buffer.byteLength(wrap([]), 'utf8'),
    sourceCopies(wrap),
  ))
    for (const r of await io.query(wrap(pack), 'key_max', signal)) {
      const q = num(r, 'q', 'key_max')
      if (q < 0 || q >= counters.length)
        throw new DbPlantProtocolError(`key_max.q: ${q} is outside the batch`)
      const m = nullableStr(r, 'm', 'key_max')
      out[q] =
        m === null
          ? { kind: 'max', value: 0n }
          : INTEGER_TEXT.test(m)
            ? { kind: 'max', value: BigInt(m) }
            : { kind: 'unreadable' }
    }
  return out
}

// ------------------------------------------------------------------------------------------------ raise

/** One raise of a counter to `target` (its next allocated value). */
interface Raise {
  readonly sequence: string
  readonly statement: string
}

/** The floor of every counter (base + rank * stride, rank in sorted counter order) and the raise it needs, if any. */
function planSequenceFloors(
  counters: readonly Pick<Counter, 'sequence' | 'next' | 'ceiling' | 'ascending' | 'raiseTo'>[],
  keyMaxes: readonly KeyMax[],
  floorBase: number,
): { raises: Raise[]; atFloor: number; skipped: SequenceSkip[] } {
  const order = counters
    .map((c, i) => ({ c, max: keyMaxes[i]! }))
    .sort((a, b) => a.c.sequence.localeCompare(b.c.sequence))
  const raises: Raise[] = []
  const skipped: SequenceSkip[] = []
  let atFloor = 0
  for (const [rank, { c, max }] of order.entries()) {
    const skip = (reason: SequenceSkipReason, detail: string | null = null): void => {
      skipped.push({ sequence: c.sequence, reason, detail })
    }
    if (!c.ascending) {
      skip('not_ascending')
      continue
    }
    if (max.kind === 'unreadable') {
      skip('key_max_unreadable')
      continue
    }
    const floor = BigInt(floorBase) + BigInt(rank) * FLOOR_RANK_STRIDE
    if (bigMax(c.next, max.value + 1n) >= floor) {
      atFloor += 1
      continue
    }
    const target = bigMax(floor, max.value + KEY_MAX_HEADROOM)
    const ceiling = bigMin(c.ceiling, SEQUENCE_FLOOR_KEY_CEILING)
    if (target > ceiling) {
      skip('above_type_ceiling', `floor ${target} > ceiling ${ceiling}`)
      continue
    }
    raises.push({ sequence: c.sequence, statement: c.raiseTo(target) })
  }
  return { raises, atFloor, skipped }
}

/**
 * Applies the raises, packed into as few fail-stop write execs as the ceilings allow. A refused pack is replayed one
 * statement at a time so the refusal lands on its own counter (every raise is idempotent: upward-only, same target).
 */
async function applyRaises(
  io: SequenceFloorIo,
  raises: readonly Raise[],
  signal: AbortSignal,
): Promise<{ bumped: number; rejected: SequenceSkip[] }> {
  let bumped = 0
  const rejected: SequenceSkip[] = []
  const bySql = new Map(raises.map(r => [r.statement, r]))
  for (const pack of packUnderCeilings([...bySql.keys()], ';\n', 0, 1)) {
    try {
      await io.write(pack, signal)
      bumped += pack.length
      continue
    } catch (err) {
      signal.throwIfAborted()
      if (pack.length === 1) {
        rejected.push({
          sequence: bySql.get(pack[0]!)!.sequence,
          reason: 'bump_rejected',
          detail: errText(err),
        })
        continue
      }
    }
    for (const statement of pack)
      try {
        await io.write([statement], signal)
        bumped += 1
      } catch (err) {
        signal.throwIfAborted()
        rejected.push({
          sequence: bySql.get(statement)!.sequence,
          reason: 'bump_rejected',
          detail: errText(err),
        })
      }
  }
  return { bumped, rejected }
}

/**
 * Raises every engine-allocated integer key counter of the lab DB to its high-entropy floor (upward only). Never
 * throws for a catalog or privilege failure (typed skips); an operator abort still propagates.
 */
export async function raiseSequenceFloors(
  io: SequenceFloorIo,
  floorBase: number,
  signal: AbortSignal,
): Promise<SequenceFloorReport> {
  if (
    !Number.isSafeInteger(floorBase) ||
    floorBase < 1 ||
    BigInt(floorBase) > SEQUENCE_FLOOR_KEY_CEILING
  )
    throw new RangeError(
      `sequence floor base ${floorBase} is outside [1, ${SEQUENCE_FLOOR_KEY_CEILING}]`,
    )
  let counters: Counter[]
  let untracked: SequenceSkip[]
  let keyMaxes: KeyMax[]
  try {
    ;({ counters, untracked } = await countersOf(io, signal))
    keyMaxes = await readKeyMaxes(io, counters, signal)
  } catch (err) {
    signal.throwIfAborted()
    return {
      floorBase,
      sequencesBumped: 0,
      sequencesAtFloor: 0,
      skipped: [{ sequence: '*', reason: 'catalog_unreadable', detail: errText(err) }],
    }
  }
  const plan = planSequenceFloors(counters, keyMaxes, floorBase)
  const applied = await applyRaises(io, plan.raises, signal)
  return {
    floorBase,
    sequencesBumped: applied.bumped,
    sequencesAtFloor: plan.atFloor,
    skipped: [...plan.skipped, ...applied.rejected, ...untracked],
  }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled sequence-floor engine ${JSON.stringify(value)}`)
}
