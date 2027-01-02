/**
 * A merge gate on a fake clock: the real planner, tail queue and pay rule, with pool shards and tests-only machines that
 * are only a number of test slots. A shard asks for its next batch as the real runner does: once fewer files wait than it
 * has slots. Nothing is spawned.
 */
import { createBatchDispatch } from '../../scripts/lib/gate-batch-dispatch.mts'
import {
  leaveUntilMs,
  openBatches,
  type PlannedBeside,
  planDynamicShards,
} from '../../scripts/lib/gate-shard-balance.mts'
import { judgeQueue, type Machine } from '../../scripts/lib/tests-only-work.mts'

interface Runner {
  readonly machine: boolean
  readonly slots: number
  running: { readonly file: string; readonly end: number }[]
  waiting: string[]
  /** It was told END. */
  ended: boolean
  handed: string[]
  /** Everything it was ever handed, in ms, and since when it waits for the rule, and how long it did before. */
  handedMs: number
  waitsSince: number | null
  waitedMs: number
  /** When it joins again. */
  back: number
}

export interface FakeGate {
  readonly seconds: ReadonlyMap<string, number>
  /** Slots of each pool shard and of each tests-only machine. */
  readonly pool: readonly number[]
  /** The pool shards the gate could have had; without it: those of `pool`. */
  readonly planned?: readonly number[]
  readonly machines: readonly number[]
  /** Machines another gate holds: free `at` this many seconds into the gate by its word, and when they come (never: null). */
  readonly coming?: readonly {
    readonly slots: number
    readonly at: number
    readonly comes: number | null
  }[]
  readonly may: (file: string) => boolean
  /** The gate held the machines for its plan and they never run anything. */
  readonly stayAway?: boolean
  /** A file a machine leaves open. */
  readonly leavesOpen?: (file: string) => boolean
  /** The machines hang from this many seconds on: what they run never ends, and they ask for nothing. */
  readonly hangAt?: number
  /** Each machine is lost this many seconds into the gate. */
  readonly lostAt?: number
  /** A machine whose run proved all of its files joins again this many seconds after it; without it: never. */
  readonly backAfter?: number
}

/** The gate's length in seconds, the files each side proved, and what each machine was handed in order. */
export function fakeClockGate(o: FakeGate) {
  const msOf = (f: string) => (o.seconds.get(f) ?? 0) * 1000
  const timings = new Map([...o.seconds.keys()].map(f => [f, msOf(f)]))
  const work = { files: [...o.seconds.keys()], timings, poolMs: 0 }
  const later = o.coming ?? []
  const beside = {
    capacities: o.machines,
    coming: later.map(c => ({ slots: c.slots, inMs: c.at * 1000 })),
    may: o.may,
  }
  const untilMs = leaveUntilMs(work, o.planned ?? o.pool, beside)
  const held: PlannedBeside | null = untilMs === null ? null : { ...beside, leaveUntilMs: untilMs }
  const plan = planDynamicShards([...o.seconds.keys()], o.pool, timings, 0, held)
  const queue = createBatchDispatch([], plan.batches, async () => true)
  const runner = (machine: boolean, slots: number, waiting: readonly string[]): Runner => ({
    ...{ machine, slots, running: [], waiting: [...waiting], ended: false },
    ...{ handed: [...waiting], back: Infinity },
    ...{ handedMs: waiting.reduce((ms, f) => ms + msOf(f), 0), waitsSince: null, waitedMs: 0 },
  })
  const all = [
    ...o.pool.map((slots, i) => runner(false, slots, plan.heads[i]?.files ?? [])),
    ...(o.stayAway ? [] : o.machines.map(slots => runner(true, slots, []))),
  ]
  /** Each of `later` as a machine whose run is over until it comes. */
  const comers = later.map(c => ({
    at: c.at * 1000,
    comesMs: (c.comes ?? Infinity) * 1000,
    runner: { ...runner(true, c.slots, []), ended: true, back: (c.comes ?? Infinity) * 1000 },
  }))
  all.push(...comers.map(c => c.runner))
  const onPool: string[] = []
  const onMachines: string[] = []
  const left = new Set<string>()
  const busy = (r: Runner) => r.running.length + r.waiting.length > 0
  const may = (f: string) => o.may(f) && !left.has(f)
  const asMachine = (r: Runner): Machine => ({
    slots: r.slots,
    heldMs: Math.max(0, ...r.handed.map(msOf)),
  })
  const judge = (asks: Runner | null) =>
    judgeQueue({
      queued: queue.pending(),
      pool: all
        .filter(x => !x.machine && !x.ended)
        .map(x => ({
          slots: x.slots,
          clockMs:
            x.handedMs / x.slots + x.waitedMs + (x.waitsSince === null ? 0 : now - x.waitsSince),
        })),
      machines: all.filter(x => x.machine && (x === asks || !x.ended)).map(asMachine),
      coming: comers
        .filter(c => now < c.comesMs)
        .map(c => ({ slots: c.runner.slots, inMs: Math.max(0, c.at - now) })),
      may,
      msOf,
      leaveUntilMs: held?.leaveUntilMs ?? null,
    })
  queue.handOutBy(() => judge(null).poolTurn())
  const hung = (r: Runner) => r.machine && o.hangAt !== undefined && o.hangAt * 1000 <= now
  /** Null: END; 'wait': the rule has nothing for it yet. */
  const next = (r: Runner): readonly string[] | 'wait' | null => {
    if (!r.machine) {
      const files = queue.attach({ token: `t${queue.ledgers.length}`, logPath: '', host: '' })
      return files ?? (queue.pending().length > 0 ? 'wait' : null)
    }
    const now = judge(r)
    return queue.takeLongest(may, files => now.pays(asMachine(r), files), msOf)
  }
  let now = 0
  const step = () => {
    for (const r of all) {
      if (r.back <= now) Object.assign(r, { back: Infinity, ended: false })
      for (;;) {
        r.waiting.sort((a, b) => msOf(b) - msOf(a))
        for (const file of r.waiting.splice(0, r.slots - r.running.length))
          r.running.push({ file, end: now + msOf(file) })
        if (r.ended || r.waiting.length >= r.slots || hung(r)) break
        const files = next(r)
        if (files === 'wait') {
          r.waitsSince ??= now
          break
        }
        if (r.waitsSince !== null) r.waitedMs += now - r.waitsSince
        r.waitsSince = null
        if (!files) r.ended = true
        else {
          r.waiting.push(...files)
          r.handed.push(...files)
          r.handedMs += files.reduce((ms, f) => ms + msOf(f), 0)
        }
      }
    }
  }
  const settled = new Set<Runner>()
  /** The run of a machine is over: what it does not prove goes to the pool. */
  const settle = (r: Runner, open: string[]) => {
    settled.add(r)
    onMachines.push(...r.handed.filter(f => !open.includes(f)))
    r.handed = []
    if (open.length === 0) return void (r.back = now + (o.backAfter ?? Infinity) * 1000)
    for (const f of open) left.add(f)
    const pulls = all.filter(x => !x.machine && !x.ended).length
    if (pulls > 0) queue.giveBack(openBatches(open, pulls, msOf))
    else all.push({ ...runner(false, o.pool[0] ?? 1, open), waitedMs: now })
  }
  const lose = (r: Runner) => {
    const open = [...r.handed]
    Object.assign(r, { running: [], waiting: [], ended: true })
    settle(r, open)
  }
  const given = all.filter(r => r.machine).map(() => [] as string[])
  for (;;) {
    step()
    for (const [i, r] of all.filter(x => x.machine).entries()) {
      if (r.handed.length > 0 && !settled.has(r)) given[i] = [...r.handed]
      if (r.ended && !busy(r) && r.handed.length > 0)
        settle(r, o.leavesOpen ? r.handed.filter(o.leavesOpen) : [])
    }
    step()
    const ends = all.flatMap(r => (hung(r) ? [] : r.running.map(x => x.end)))
    // The queue is judged again all the time: here every second.
    if (all.some(r => r.waitsSince !== null)) ends.push(now + 1000)
    if (ends.length === 0) {
      const stuck = all.filter(r => hung(r) && r.handed.length > 0)
      if (stuck.length === 0) break
      for (const r of stuck) lose(r) // no pool shard runs: the gate stops them (here at once)
      continue
    }
    const lost = o.lostAt !== undefined && o.lostAt * 1000 > now ? o.lostAt * 1000 : Infinity
    // One that comes back to an empty queue does not make the gate longer.
    const back = queue.pending().length ? all.map(r => r.back) : []
    now = Math.min(...ends, lost, ...back)
    for (const r of all) {
      if (hung(r)) continue
      const done = r.running.filter(x => x.end <= now).map(x => x.file)
      r.running = r.running.filter(x => x.end > now)
      if (!r.machine) onPool.push(...done)
      else if (now === lost && r.handed.length > 0) lose(r)
    }
  }
  return { seconds: now / 1000, onPool, onMachines, given, plan, queued: queue.pending().length }
}
