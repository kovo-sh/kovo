/**
 * Which queued work of a merge gate pays on a tests-only machine (tests-only-gate.mts), in wall time.
 *
 * A file such a machine leaves open runs again on a pool node, and nobody hears of it before the machine's run ends. So
 * it gets files only while the pool shards need longer for the rest of the queue than
 *   - the machine needs for these files, plus
 *   - the second run of the longest file it was ever handed in this run (an earlier run of it left nothing open).
 * What the pool shards run already is not counted, so the real room is larger. Files that share a node's test slots end
 * no sooner than the longest of them, and no sooner than their sum over the slots (`wallMs`).
 */

type MsOf = (file: string) => number

const sumMs = (files: readonly string[], msOf: MsOf) => files.reduce((ms, f) => ms + msOf(f), 0)
const longestMs = (files: readonly string[], msOf: MsOf) =>
  files.reduce((ms, f) => Math.max(ms, msOf(f)), 0)
/** The least wall time of files that take `sum` ms one by one, the longest `longest`, on `slots` test slots. */
const wallMs = (sum: number, longest: number, slots: number) => Math.max(longest, sum / slots)

/** The queue of a gate when a tests-only machine asks for work. Test slots are free cores at the pick (`capacity`). */
export interface QueueNow {
  readonly queued: readonly (readonly string[])[]
  /** Slots of each pool shard that still pulls; none: nothing pays. */
  readonly pool: readonly number[]
  /** Slots of the asking machine, and of the other tests-only machines that take from the queue. */
  readonly own: number
  readonly others: readonly number[]
  readonly msOf: MsOf
}

/** Whether `files`, all of them queued, pay on a machine that was handed `held` before (see the header). */
export function paysNow(
  q: QueueNow,
  held: readonly string[],
): (files: readonly string[]) => boolean {
  if (q.pool.length === 0) return () => false
  const slots = [...q.pool, q.own, ...q.others].reduce((a, b) => a + b, 0)
  const queue = q.queued.flat().sort((a, b) => q.msOf(b) - q.msOf(a))
  const total = sumMs(queue, q.msOf)
  const longestHeld = longestMs(held, q.msOf)
  return files => {
    const taken = new Set(files)
    const sum = sumMs(files, q.msOf)
    const longest = longestMs(files, q.msOf)
    const next = queue.find(f => !taken.has(f))
    const rest = wallMs(total - sum, next === undefined ? 0 : q.msOf(next), slots)
    return rest > wallMs(sum, longest, q.own) + Math.max(longest, longestHeld)
  }
}

/**
 * The work a tests-only machine gets of `queued`: the longest file that pays, then the files of its batch, slowest
 * first, as long as all of them together still pay. Null: nothing pays.
 */
export function longestThatPays(
  queued: readonly (readonly string[])[],
  may: (file: string) => boolean,
  pays: (files: readonly string[]) => boolean,
  msOf: MsOf,
): string[] | null {
  const slowest = (files: readonly string[]) => files.filter(may).sort((a, b) => msOf(b) - msOf(a))
  const first = slowest(queued.flat()).find(f => pays([f]))
  if (first === undefined) return null
  const out = [first]
  for (const f of slowest(queued.find(b => b.includes(first)) ?? []))
    if (f !== first && pays([...out, f])) out.push(f)
  return out
}
