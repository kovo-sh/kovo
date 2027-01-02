/**
 * Who takes the queued files of a merge gate beside tests-only machines (tests-only-gate.mts), in wall time. One
 * judgment (`judgeQueue`) answers every question: what a machine gets, what a pool shard gets, and what the planner
 * (gate-shard-balance.mts) leaves for the machines.
 *
 * The pool shards leave the files the machines may run to them (`leaves`) as long as the gate then ends no later than
 * the pool shards it could have had would have needed alone, if it was planned beside enough machines to do all such
 * files in that time (`leaveUntilMs`). Beside one or two they all share, and the gate keeps the time that saves. Where
 * the gate stands is the pool shard that is furthest behind: the work it was handed over its slots, plus the time it waited
 * (`clockMs`). So a machine that hangs cannot keep the pool waiting: the wait itself uses up the room. Else all share.
 *
 * A machine another gate holds counts from the time that gate says it will be free (`coming`, tests-only-board.mts). Until
 * then the pool shards take its part last (`left`): the slowest files it may run, as many as it can finish from that time
 * on, with time for a second run of the longest. But they do not stand idle for it, unless the gate would end in time
 * without it too: it may come late, or never.
 *
 * A file a machine leaves open runs again on a pool node, and nobody hears of it before the machine's run ends. So it
 * gets files only while the rest of the queue takes longer than
 *   - the machine needs for these files, plus
 *   - the second run of the longest file it was ever handed in this run (an earlier run of it left nothing open).
 * The rest is done by whoever works on it: by all of them when they share, else the machines' files by the machines
 * and the others by the pool shards. What they run already is not counted, so the real room is larger. Files that share
 * a node's test slots end no sooner than the longest of them, and no sooner than their sum over the slots (`wallMs`).
 *
 * Once no pool shard runs, only the machines hold the gate. A cancelled run proves nothing, so all its files would run
 * again. `soonerOnPool` names the machines where even that ends sooner than the machine does (`endsInMs`).
 */

type MsOf = (file: string) => number

const sumOf = (values: readonly number[]) => values.reduce((a, b) => a + b, 0)
/** The least wall time of files that take `sum` ms one by one, the longest `longest`, on `slots` test slots. */
const wallMs = (sum: number, longest: number, slots: number) =>
  sum === 0 ? 0 : Math.max(longest, sum / slots)

/** A tests-only machine that takes work from the queue. Test slots are free cores at the pick (`capacity`). */
export interface Machine {
  readonly slots: number
  /** The longest file it was handed in this run. */
  readonly heldMs: number
}

/** A machine another gate still holds, and in how long it is predicted to be free. */
export interface Coming {
  readonly slots: number
  readonly inMs: number
}

/** The queue of a gate now. */
export interface QueueNow {
  readonly queued: readonly (readonly string[])[]
  /** Each pool shard that still pulls: its slots, and how far into the gate it is (see the header). */
  readonly pool: readonly { readonly slots: number; readonly clockMs: number }[]
  /** Every machine that takes work, one that asks now included. */
  readonly machines: readonly Machine[]
  readonly coming: readonly Coming[]
  /** What the machines may run. */
  readonly may: (file: string) => boolean
  readonly msOf: MsOf
  /**
   * How long the gate may take for leaving files to the machines (`leaveUntilMs`, gate-shard-balance.mts); 0: they are too
   * few for that. Null: it was not planned beside any, and they only join.
   */
  readonly leaveUntilMs: number | null
}

/** What a pool shard that asks for work gets of a queue that is not empty. */
export type PoolTurn =
  | { readonly kind: 'next' }
  | { readonly kind: 'these'; readonly files: readonly string[] }
  | { readonly kind: 'wait' }

export interface QueueJudgment {
  /** The pool shards leave the files that pay on a machine to the machines. */
  readonly leaves: boolean
  /** The files the pool shards take last, or not at all when it `leaves` them. */
  readonly left: ReadonlySet<string>
  /** How long the queue has work for the machines that take it, once they are done with what they run. */
  readonly lastsMs: number
  /** Whether `files`, all of them queued and allowed there, pay on `machine`. */
  pays(machine: Machine, files: readonly string[]): boolean
  poolTurn(): PoolTurn
}

/**
 * The part of `order` (slowest first) that the machines can finish by `untilMs`, the longest twice. None of a file they
 * would decline when they come, for the rest is too short for its second run (`QueueJudgment.pays`).
 */
function partInTime(
  order: readonly { readonly f: string; readonly ms: number }[],
  machines: readonly { readonly slots: number; readonly fromMs: number }[],
  untilMs: number,
): string[] {
  const sum = sumOf(order.map(o => o.ms))
  const slots = sumOf(machines.map(m => m.slots))
  const from = order.findIndex(
    o => (sum - o.ms) / slots > 2 * o.ms && machines.some(m => m.fromMs + 2 * o.ms <= untilMs),
  )
  if (from < 0) return []
  const second = order[from].ms
  let roomMs = sumOf(machines.map(m => m.slots * Math.max(0, untilMs - second - m.fromMs)))
  const part: string[] = []
  for (const { f, ms } of order.slice(from)) {
    if (ms > roomMs) continue
    roomMs -= ms
    part.push(f)
  }
  return part
}

/** Where the gate stands: its pool shard that is furthest behind. */
export const gateClockMs = (pool: QueueNow['pool']) =>
  pool.reduce((ms, p) => Math.min(ms, p.clockMs), Infinity)

export function judgeQueue(q: QueueNow): QueueJudgment {
  const { msOf } = q
  const stack = (files: readonly string[]) => {
    const order = files.map(f => ({ f, ms: msOf(f) })).sort((a, b) => b.ms - a.ms)
    return { order, sum: sumOf(order.map(o => o.ms)) }
  }
  type Stack = ReturnType<typeof stack>
  /** The wall time of `s` without `gone`, which are all in it. */
  const without = (s: Stack, gone: ReadonlySet<string>, goneMs: number, slots: number) =>
    wallMs(Math.max(0, s.sum - goneMs), s.order.find(o => !gone.has(o.f))?.ms ?? 0, slots)
  const files = q.queued.flat()
  const poolSlots = sumOf(q.pool.map(p => p.slots))
  const machineSlots = sumOf(q.machines.map(m => m.slots))
  const all = stack(files)
  const allowed = stack(files.filter(q.may))
  const barred = stack(files.filter(f => !q.may(f)))
  const none: ReadonlySet<string> = new Set()
  const barredWall = without(barred, none, 0, poolSlots)
  const paysWhen = (leaves: boolean) => (m: Machine, asked: readonly string[]) => {
    if (q.pool.length === 0) return false
    const gone = new Set(asked)
    const ms = asked.map(msOf)
    const sum = sumOf(ms)
    const longest = Math.max(0, ...ms)
    const rest = leaves
      ? Math.max(barredWall, without(allowed, gone, sum, machineSlots))
      : without(all, gone, sum, poolSlots + machineSlots)
    return rest > wallMs(sum, longest, m.slots) + Math.max(longest, m.heldMs)
  }
  /** The allowed files that pay on some machine: a shorter file always pays where a longer one does. */
  const payingWhen = (leaves: boolean) => {
    const pays = paysWhen(leaves)
    const from = allowed.order.findIndex(o => q.machines.some(m => pays(m, [o.f])))
    return from < 0 ? [] : allowed.order.slice(from)
  }
  const ifLeft = q.leaveUntilMs === null ? [] : payingWhen(true)
  /** The machines finish them, with time for a second run of the longest, before the gate would have ended alone. */
  const leaves =
    q.leaveUntilMs !== null &&
    ifLeft.length > 0 &&
    gateClockMs(q.pool) +
      wallMs(sumOf(ifLeft.map(o => o.ms)), ifLeft[0]?.ms ?? 0, machineSlots) +
      (ifLeft[0]?.ms ?? 0) <=
      q.leaveUntilMs
  const paying = leaves ? ifLeft : payingWhen(false)
  const clockMs = gateClockMs(q.pool)
  const part = () =>
    q.leaveUntilMs === null || q.pool.length === 0 || q.coming.length === 0
      ? []
      : partInTime(
          allowed.order,
          [
            ...q.machines.map(m => ({ slots: m.slots, fromMs: clockMs })),
            ...q.coming.map(c => ({ slots: c.slots, fromMs: clockMs + c.inMs })),
          ],
          q.leaveUntilMs,
        )
  const left = new Set(leaves ? paying.map(o => o.f) : part())
  /** The pool shards alone would still end in time: until then they can wait for a machine that may never come. */
  const spare = () =>
    sumOf(q.pool.map(p => p.slots * p.clockMs)) + all.sum <= (q.leaveUntilMs ?? 0) * poolSlots
  const theirMs = leaves ? sumOf(paying.map(o => o.ms)) : all.sum
  return {
    leaves,
    left,
    lastsMs: paying.length === 0 ? 0 : theirMs / (leaves ? machineSlots : poolSlots + machineSlots),
    pays: paysWhen(leaves),
    poolTurn() {
      const nobody = q.machines.length + q.coming.length === 0
      if (q.leaveUntilMs === null || q.pool.length === 0 || nobody) return { kind: 'next' }
      const firstOf = (own: (f: string) => boolean) =>
        (q.queued.find(b => b.some(own)) ?? []).filter(own)
      const kept = firstOf(f => !q.may(f))
      if (kept.length > 0) return { kind: 'these', files: kept }
      if (left.size === 0) return { kind: 'next' }
      const declined = firstOf(f => !left.has(f))
      if (declined.length > 0) return { kind: 'these', files: declined }
      return leaves || spare() ? { kind: 'wait' } : { kind: 'next' }
    },
  }
}

/** What a tests-only machine still runs once no pool shard does. */
export interface MachineRest {
  readonly slots: number
  /** Everything its run was handed: all of it is open when the run is cancelled. */
  readonly handed: readonly string[]
  readonly finished: ReadonlySet<string>
  /** How far off the end is that was predicted when it last got files; negative: it is late. */
  readonly dueInMs: number
  /** It is cancelled already, and its files are on their way to the pool. */
  readonly cancelled: boolean
}

/** The predicted wall time of `files` on `slots` test slots. */
export const filesWallMs = (files: readonly string[], slots: number, msOf: MsOf) => {
  const ms = files.map(msOf)
  return wallMs(
    sumOf(ms),
    ms.reduce((a, b) => Math.max(a, b), 0),
    slots,
  )
}

/**
 * When a machine will be done. In time: when its open files are, or at the predicted end if that is sooner, for some of
 * them run already. Late: no sooner than its open files take, and it may need as long again as it is late by now. So one
 * that hangs loses against the pool in the end, and one that only has its receipt left to print is not cancelled for it.
 */
const endsInMs = (m: MachineRest, msOf: MsOf) => {
  const open = m.handed.filter(f => !m.finished.has(f))
  const restMs = filesWallMs(open, m.slots, msOf)
  return m.dueInMs >= 0 ? Math.min(restMs, m.dueInMs) : Math.max(restMs, -m.dueInMs)
}

/**
 * The machines to cancel: all files of each run sooner on the free pool nodes (`freeSlots`, in the order they get work)
 * than the machine ends. The files of one machine go to one node, after those that are on their way there.
 */
export function soonerOnPool<M extends MachineRest>(
  machines: readonly M[],
  freeSlots: readonly number[],
  msOf: MsOf,
): M[] {
  const moved = freeSlots.map((): string[] => [])
  let moves = 0
  const endOf = new Map(machines.map(m => [m, endsInMs(m, msOf)]))
  const lastFirst = machines
    .filter(m => !m.cancelled)
    .sort((a, b) => (endOf.get(b) ?? 0) - (endOf.get(a) ?? 0))
  const move = (m: M) => void moved[moves++ % moved.length].push(...m.handed)
  for (const m of machines) if (m.cancelled) move(m)
  return lastFirst.filter(m => {
    const at = moves % moved.length
    const poolMs = filesWallMs([...moved[at], ...m.handed], freeSlots[at], msOf)
    if (poolMs >= (endOf.get(m) ?? 0)) return false
    move(m)
    return true
  })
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
