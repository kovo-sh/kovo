/**
 * Lab DB sequence floors (`layer: runtime`, `db-plant.ts` sibling). A freshly seeded lab allocates 1-2 digit integer
 * keys (`/edit/1/`, `{"pk": 10}`), and such a value already occurs in the warmup bytes (`http/1.1`, `10px`, `id=1`), so
 * a fresh record's key can never be told apart from bytes seen before it. Right after introspection the plant (or, on
 * a pre-seeded lab, the lab-boot step after its read-only seed adoption) raises every engine-allocated integer key counter of the lab DB to a high-entropy floor: Postgres sequences (`setval`),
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
import { type DbSequenceCatalog, type DbSequenceCounter, DRIVERS } from './db-engine/driver.ts'
import {
  DbPlantProtocolError,
  decodeStreamQuery,
  integerOf,
  type StreamQuery,
  streamQuery,
} from './db-engine/stream.ts'
import type { DbEngine, DbSchemaGraph } from './db-plant.ts'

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

/** Why a counter was not raised (exhaustive: a new reason fails every switch over it). */
export type SequenceFloorSkipReason =
  /** The floor lies past the counter's own type range (or the signed 32-bit range): raising it would overflow. */
  | 'above_type_ceiling'
  /** A descending sequence: its next value is never raised. */
  | 'not_ascending'
  /** The catalog says this login may not read or raise the counter, or may not read the key column bounding it. */
  | 'access_denied'
  /** The engine refused the raising statement (lock, read-only object). */
  | 'bump_rejected'
  /** The key column's `MAX` is not an integer: the counter's headroom is unknown. */
  | 'key_max_unreadable'
  /** A SQLite `INTEGER PRIMARY KEY` table with no `sqlite_sequence` row: its next rowid has no upward-only lever. */
  | 'sqlite_rowid_untracked'
  /** The counter catalog (or its key maxima) could not be read: no counter of this database was raised. */
  | 'catalog_unreadable'

interface SequenceSkip {
  readonly sequence: string
  readonly reason: SequenceFloorSkipReason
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
  readonly graph: DbSchemaGraph
  /** The counter catalog this engine release runs. */
  readonly catalog: (signal: AbortSignal) => Promise<DbSequenceCatalog>
  /** One read statement's whole stdout. */
  readonly read: (sql: string, signal: AbortSignal) => Promise<string>
  readonly write: (statements: readonly string[], signal: AbortSignal) => Promise<void>
}

/** The quoted relation and key column whose `MAX` bounds a counter from below (null: not tied to a column). */
type KeyColumn = { readonly from: string; readonly column: string } | null

/** Greatest value a Postgres `smallint` key column stores. */
// kovo-cap: physical:SIGNED_INT16_KEY_RANGE (largest key an int2 column stores)
const SMALLINT_KEY_CEILING = 2n ** 15n - 1n

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

// @syntactic-regex: wire-grammar SQL base-10 integer literal as the engine renders it — not a semantic classifier.
const INTEGER_TEXT = /^-?\d+$/

const bigMax = (a: bigint, b: bigint): bigint => (a > b ? a : b)
const bigMin = (a: bigint, b: bigint): bigint => (a < b ? a : b)

// ------------------------------------------------------------------------------------------------ catalogs

/** The database's counters, and the integer keys no counter tracks. */
async function countersOf(
  io: SequenceFloorIo,
  signal: AbortSignal,
): Promise<{ counters: DbSequenceCounter[]; untracked: SequenceSkip[] }> {
  const catalog = await io.catalog(signal)
  const { present, sql } = catalog
  const stored =
    present === null ||
    decodeStreamQuery(present, await io.read(present.sql, signal), 'sequences_present').length > 0
  const counters = stored ? catalog.countersOf(await io.read(sql, signal)) : []
  const tracked = new Set(counters.map(c => c.sequence))
  const untracked = catalog
    .untrackedTables(io.graph, tracked)
    .sort((a, b) => a.localeCompare(b))
    .map((sequence): SequenceSkip => ({ sequence, reason: 'sqlite_rowid_untracked', detail: null }))
  return { counters, untracked }
}

function keyColumnOf({ engine, graph }: SequenceFloorIo, counter: DbSequenceCounter): KeyColumn {
  // A read of a denied key would fail the whole batch.
  if (counter.access === 'denied') return null
  const { sql } = DRIVERS[engine]
  const { key } = counter
  switch (key.kind) {
    case 'column':
      return { from: sql.insertInto(key.relation), column: key.column }
    case 'primary_key_of': {
      const table = graph.tables.get(key.table)
      const [column, ...more] = table?.primaryKey ?? []
      return table === undefined || column === undefined || more.length > 0
        ? null
        : { from: sql.insertInto(table.relation), column }
    }
    case 'untied':
      return null
    default:
      return assertNever(key)
  }
}

/**
 * The highest key both the counter and the column it fills can hold. A Postgres sequence keeps its own `bigint` range
 * even when the column it is owned by is a `smallint`, so the column's declared type is read from the schema graph.
 */
function ceilingOf({ graph }: SequenceFloorIo, { key, ceiling }: DbSequenceCounter): bigint {
  if (key.kind !== 'column') return ceiling
  const { schema, name } = key.relation
  for (const { relation, columns } of graph.tables.values())
    if (relation.schema === schema && relation.name === name)
      return columns.get(key.column)?.declaredType === 'smallint'
        ? bigMin(ceiling, SMALLINT_KEY_CEILING)
        : ceiling
  return ceiling
}

// ------------------------------------------------------------------------------------------------ key maxima

/** Statements packed greedily, in order, under the compound-term and argv-byte ceilings of one engine exec. */
function packUnderCeilings(parts: readonly string[], joiner: string, overhead: number): string[][] {
  const packs: string[][] = []
  let open: string[] = []
  let bytes = overhead
  for (const part of parts) {
    const size = Buffer.byteLength(part, 'utf8') + Buffer.byteLength(joiner, 'utf8')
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
  counters: readonly DbSequenceCounter[],
  signal: AbortSignal,
): Promise<KeyMax[]> {
  const { sql } = DRIVERS[io.engine]
  const out: KeyMax[] = counters.map(() => ({ kind: 'max', value: 0n }))
  const branches = counters.flatMap((counter, i) => {
    const key = keyColumnOf(io, counter)
    if (key === null) return []
    const max = sql.asText(sql.max(sql.column(key.column, 'text')))
    return [`SELECT ${i} AS ${sql.ident('q')}, ${max} AS ${sql.ident('m')} FROM ${key.from}`]
  })
  const wrap = (parts: readonly string[]): StreamQuery<'q' | 'm'> =>
    streamQuery(
      sql.streamRows,
      { q: `b.${sql.ident('q')}`, m: `b.${sql.ident('m')}` },
      `(${parts.join(' UNION ALL ')}) AS b`,
    )
  const overhead = Buffer.byteLength(wrap([]).sql, 'utf8')
  for (const pack of packUnderCeilings(branches, ' UNION ALL ', overhead)) {
    const query = wrap(pack)
    for (const r of decodeStreamQuery(query, await io.read(query.sql, signal), 'key_max')) {
      const q = Number(integerOf(r, 'q', 'key_max'))
      if (q < 0 || q >= counters.length)
        throw new DbPlantProtocolError(`key_max.q: ${q} is outside the batch`)
      const { m } = r
      out[q] =
        m === null
          ? { kind: 'max', value: 0n }
          : INTEGER_TEXT.test(m)
            ? { kind: 'max', value: BigInt(m) }
            : { kind: 'unreadable' }
    }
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
  io: SequenceFloorIo,
  counters: readonly DbSequenceCounter[],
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
    const skip = (reason: SequenceFloorSkipReason, detail: string | null = null): void => {
      skipped.push({ sequence: c.sequence, reason, detail })
    }
    if (c.access === 'denied') {
      skip('access_denied')
      continue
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
    const ceiling = bigMin(ceilingOf(io, c), SEQUENCE_FLOOR_KEY_CEILING)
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
  for (const pack of packUnderCeilings([...bySql.keys()], ';\n', 0)) {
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
  let counters: DbSequenceCounter[]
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
  const plan = planSequenceFloors(io, counters, keyMaxes, floorBase)
  const applied = await applyRaises(io, plan.raises, signal)
  return {
    floorBase,
    sequencesBumped: applied.bumped,
    sequencesAtFloor: plan.atFloor,
    skipped: [...plan.skipped, ...applied.rejected, ...untracked],
  }
}

function assertNever(value: never): never {
  throw new Error(`Unhandled sequence-floor key ${JSON.stringify(value)}`)
}
