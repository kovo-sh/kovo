/**
 * What moved in a fork's databases between two whole reads of it (`layer: verify`), for the host-attested setup of a race twin
 * (`prove-twin-race.ts`). A lab may have far more rows than this process has memory, so a read is kept as one digest for each
 * row ({@link ForkRowsIndex}). Two of those say which rows moved, and only these are then read whole, before and after.
 */
import { createHash } from 'node:crypto'
import type { DbRowObservation } from '../../host-db-snapshot-log.ts'
import type { SetupRowChange, SetupStateChange } from '../../kernel/support/twin-state-binding.ts'
import type { DbScopeRows, DbScopeRowsOfPlant } from '../../runtime/lab/db-row-snapshot.ts'
import type { ProveDbSnapshotPort } from './prove-host-ports.ts'
import type { ProveTwinUniverse } from './prove-sealed-round-facts.ts'

/** Every row of every database of one fork, or why the host could not read them all. */
export type ForkRows =
  | { readonly kind: 'read'; readonly index: ForkRowsIndex }
  | { readonly kind: 'unread'; readonly reason: string }

const unread = (reason: string): Extract<ForkRows, { readonly kind: 'unread' }> => ({
  kind: 'unread',
  reason,
})

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

const DIGEST_BYTES = 16
/** A name, then what stands under it. */
const ENTRY_BYTES = 2 * DIGEST_BYTES
const digestOf = (text: string): Buffer =>
  createHash('sha256').update(text).digest().subarray(0, DIGEST_BYTES)
const spelled = (digest: Buffer): string => digest.toString('latin1')

/** The cells of a row of a keyless table with every instant read alike (`NULL` stays apart: no clock explains it). */
const tupleOf = (row: DbRowObservation): string =>
  JSON.stringify(
    row.cells.map(c => {
      if (c.value.kind === 'null') return [c.column, null]
      return [c.column, c.valueClass === 'temporal' ? 'instant' : c.value.spelling]
    }),
  )
const cellsText = (row: DbRowObservation): string => JSON.stringify([row.table, row.cells])

/**
 * How two reads find a row again. One of a table with a primary key has its name alone. The rows of a keyless table whose
 * tuples are equal share one, and are told apart by their place among themselves ({@link SharedRow}).
 */
function nameOf({ plantIndex, isKeyed }: DbScopeRowsOfPlant, row: DbRowObservation): Buffer {
  return isKeyed(row.table)
    ? digestOf(JSON.stringify(['key', plantIndex, row.table, row.pk]))
    : digestOf(JSON.stringify(['tuple', plantIndex, row.table, tupleOf(row)]))
}

/** One whole read, as the sorted digests of its rows. */
export class ForkRowsIndex {
  readonly plants: readonly DbScopeRowsOfPlant[]
  readonly #entries: Buffer
  /** The entries in the order of their bytes. */
  readonly #order: Uint32Array

  private constructor(plants: readonly DbScopeRowsOfPlant[], entries: Buffer) {
    this.plants = plants
    this.#entries = entries
    this.#order = Uint32Array.from({ length: entries.length / ENTRY_BYTES }, (_, at) => at).sort(
      (a, b) => this.#compared(a, b, ENTRY_BYTES),
    )
  }

  /** Rejects when two rows have one key: a name then says nothing. */
  static async of(plants: readonly DbScopeRowsOfPlant[]): Promise<ForkRowsIndex> {
    let entries = Buffer.alloc(0)
    let size = 0
    for (const plant of plants)
      for await (const row of plant.rows()) {
        if (size === entries.length) {
          const more = Buffer.alloc(Math.max(ENTRY_BYTES * 1024, 2 * size))
          entries.copy(more)
          entries = more
        }
        const name = nameOf(plant, row)
        name.copy(entries, size)
        digestOf(cellsText(row)).copy(entries, size + DIGEST_BYTES)
        size += ENTRY_BYTES
      }
    const index = new ForkRowsIndex(plants, entries.subarray(0, size))
    await index.#demandOneRowPerKey()
    return index
  }

  get size(): number {
    return this.#order.length
  }
  entry(at: number): Buffer {
    const from = this.#order[at]! * ENTRY_BYTES
    return this.#entries.subarray(from, from + ENTRY_BYTES)
  }

  #compared(a: number, b: number, bytes: number): number {
    const [from, other] = [a * ENTRY_BYTES, b * ENTRY_BYTES]
    return this.#entries.compare(this.#entries, other, other + bytes, from, from + bytes)
  }

  async #demandOneRowPerKey(): Promise<void> {
    const shared = new Set<string>()
    for (let at = 1; at < this.size; at += 1)
      if (this.#compared(this.#order[at - 1]!, this.#order[at]!, DIGEST_BYTES) === 0)
        shared.add(spelled(this.entry(at).subarray(0, DIGEST_BYTES)))
    if (shared.size === 0) return
    for (const plant of this.plants)
      for await (const row of plant.rows())
        if (plant.isKeyed(row.table) && shared.has(spelled(nameOf(plant, row))))
          throw new Error('two rows of a fork have one primary key')
  }
}

/** Reads every row of a fork now. It can be compared for as long as the fork lives. */
export async function readForkRows(
  db: ProveDbSnapshotPort,
  signal: AbortSignal,
): Promise<ForkRows> {
  if (db.kind === 'unavailable') return unread(db.reason)
  const scope: DbScopeRows = await db.streamScope(signal)
  if (scope.kind !== 'complete') return unread(`fork_db_${scope.kind}`)
  // A table the read left out may hold what tells the twins' objects apart.
  if (scope.plants.some(plant => plant.hasUnread)) return unread('fork_db_table_unread')
  try {
    return { kind: 'read', index: await ForkRowsIndex.of(scope.plants) }
  } catch {
    return unread(signal.aborted ? 'fork_db_truncated' : 'fork_db_refused')
  }
}

/** The names under which `pre` and `post` do not hold the same, each with the digests only one of them has. */
function movedOf(pre: ForkRowsIndex, post: ForkRowsIndex): Map<string, Set<string>> {
  const moved = new Map<string, Set<string>>()
  const note = (entry: Buffer): void => {
    const name = spelled(entry.subarray(0, DIGEST_BYTES))
    const held = moved.get(name) ?? new Set()
    moved.set(name, held.add(spelled(entry.subarray(DIGEST_BYTES))))
  }
  let [a, b] = [0, 0]
  while (a < pre.size || b < post.size) {
    const order =
      a === pre.size ? 1 : b === post.size ? -1 : Buffer.compare(pre.entry(a), post.entry(b))
    if (order < 0) note(pre.entry(a++))
    else if (order > 0) note(post.entry(b++))
    else {
      a += 1
      b += 1
    }
  }
  return moved
}

/** One row that moved, or a keyless one whose place among its equals did, under the key the change is told by. */
interface MovedRow {
  readonly plantIndex: number
  readonly isKeyed: boolean
  readonly row: DbRowObservation
}

/** The rows of a keyless table under one name, from the first one on that moved. */
interface SharedRow {
  readonly from: string
  /** How many stand before it, in the order of their texts. They are the same in both reads. */
  before: number
  readonly rows: { readonly text: string; readonly moved: MovedRow; readonly tuple: string }[]
}

/**
 * The rows of `index` that stand under a name of `moved`, in the order of a whole read: by database, those with a key by table and
 * key, then the others by their text. `firstMoved`: for each name of a keyless table, the first text that only one read has.
 *
 * Identical rows of a keyless table each are a row of their own, numbered in the order of their texts, so that a second copy shows.
 * The NUL prefix keeps the key from ever spelling an id a setup served.
 */
async function movedRowsOf(
  index: ForkRowsIndex,
  moved: ReadonlyMap<string, unknown>,
  firstMoved: ReadonlyMap<string, string>,
): Promise<Map<string, MovedRow>> {
  const keyed: MovedRow[] = []
  const shared = new Map<string, SharedRow>()
  for (const plant of index.plants)
    for await (const row of plant.rows()) {
      const name = spelled(nameOf(plant, row))
      if (!moved.has(name)) continue
      const isKeyed = plant.isKeyed(row.table)
      const found = { plantIndex: plant.plantIndex, isKeyed, row }
      if (isKeyed) {
        keyed.push(found)
        continue
      }
      const from = firstMoved.get(name) ?? ''
      const group = shared.get(name) ?? { from, before: 0, rows: [] }
      shared.set(name, group)
      const text = cellsText(row)
      if (text < from) group.before += 1
      else group.rows.push({ text, moved: found, tuple: tupleOf(row) })
    }
  const keyless = [...shared.values()].flatMap(({ before, rows }) =>
    rows
      .sort((a, b) => byText(a.text, b.text))
      .map(({ text, moved: one, tuple }, at) => {
        const pk = `\u0000keyless:${before + at}:${tuple}`
        return { text, moved: { ...one, row: { ...one.row, pk } } }
      }),
  )
  keyless.sort((a, b) => byText(a.text, b.text))
  keyed.sort((a, b) => byText(a.row.table, b.row.table) || byText(a.row.pk, b.row.pk))
  const all = [...keyed, ...keyless.map(one => one.moved)].sort(
    (a, b) => a.plantIndex - b.plantIndex,
  )
  return new Map(
    all.map(one => [JSON.stringify([one.plantIndex, one.row.table, one.row.pk]), one] as const),
  )
}

/** For each name of a keyless table in `moved`, the first text that only one of the reads has. */
async function firstMovedOf(
  reads: readonly ForkRowsIndex[],
  moved: ReadonlyMap<string, ReadonlySet<string>>,
): Promise<Map<string, string>> {
  const first = new Map<string, string>()
  for (const { plants } of reads)
    for (const plant of plants)
      for await (const row of plant.rows()) {
        if (plant.isKeyed(row.table)) continue
        const name = spelled(nameOf(plant, row))
        const digests = moved.get(name)
        if (digests === undefined) continue
        const text = cellsText(row)
        if (!digests.has(spelled(digestOf(text)))) continue
        const known = first.get(name)
        if (known === undefined || text < known) first.set(name, text)
      }
  return first
}

/** One key spelling whatever its letter case or dashes (a UUID also reads as its raw bytes' hex). */
const foldedKey = (v: string): string => v.toLowerCase().replaceAll('-', '')

/** Those of `values` that some text cell of the read holds, whole or within a longer one, however it is spelled. */
async function heldIn(index: ForkRowsIndex, values: Iterable<string>): Promise<Set<string>> {
  const wanted = new Map([...values].map(value => [value, foldedKey(value)] as const))
  const held = new Set<string>()
  for (const { rows } of index.plants)
    for await (const row of rows())
      for (const { value } of row.cells) {
        if (wanted.size === 0) return held
        if (value.kind === 'null') continue
        const cell = foldedKey(value.spelling)
        for (const [one, folded] of wanted)
          if (cell.includes(folded)) {
            held.add(one)
            wanted.delete(one)
          }
      }
  return held
}

/** The rows that moved between two whole reads of one twin's fork, each as it was and as it is. */
export async function rowChangeOf(
  universe: ProveTwinUniverse,
  pre: ForkRows,
  post: ForkRows,
): Promise<SetupStateChange> {
  if (universe.kind !== 'fork') return unread(universe.forkUnavailable)
  if (pre.kind === 'unread') return pre
  if (post.kind === 'unread') return post
  try {
    const rows = await changesOf(pre.index, post.index)
    return { kind: 'observed', forkId: universe.forkId, rows }
  } catch {
    // The fork ended meanwhile, and its rows with it.
    return unread('fork_db_gone')
  }
}

async function changesOf(pre: ForkRowsIndex, post: ForkRowsIndex): Promise<SetupRowChange[]> {
  const moved = movedOf(pre, post)
  if (moved.size === 0) return []
  const firstMoved = await firstMovedOf([pre, post], moved)
  const was = await movedRowsOf(pre, moved, firstMoved)
  const now = await movedRowsOf(post, moved, firstMoved)
  const uniqueColumns = new Map(post.plants.map(p => [p.plantIndex, p.uniqueColumns]))
  const changes = [...new Set([...was.keys(), ...now.keys()])].flatMap(key => {
    const [before, after] = [was.get(key)?.row.cells ?? null, now.get(key)?.row.cells ?? null]
    if (JSON.stringify(before) === JSON.stringify(after)) return []
    const { plantIndex: database, row } = (now.get(key) ?? was.get(key))!
    const unique = uniqueColumns.get(database)?.get(row.table) ?? []
    const codes = (before === null ? (after ?? []) : []).flatMap(c =>
      unique.includes(c.column) && c.value.kind === 'text'
        ? [[c.column, c.value.spelling] as const]
        : [],
    )
    return [{ change: { database, table: row.table, pk: row.pk, before, after }, codes }]
  })
  const names = changes.flatMap(({ change, codes }) => [change.pk, ...codes.map(([, v]) => v)])
  const held = await heldIn(pre, names)
  return changes.map(({ change, codes }): SetupRowChange => ({
    ...{ ...change, keyHeldBefore: held.has(change.pk) },
    newUniqueColumns: codes.flatMap(([column, value]) => (held.has(value) ? [] : [column])),
  }))
}
