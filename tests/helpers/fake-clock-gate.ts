/**
 * A merge gate on a fake clock: the real planner, tail queue and pay rule, with pool shards and tests-only machines that
 * are only a number of test slots. A shard asks for its next batch as the real runner does: once fewer files wait than it
 * has slots. Nothing is spawned.
 */
import { createBatchDispatch } from '../../scripts/lib/gate-batch-dispatch.mts'
import { type HeldMachines, planDynamicShards } from '../../scripts/lib/gate-shard-balance.mts'
import { paysNow } from '../../scripts/lib/tests-only-work.mts'

interface Runner {
  readonly machine: boolean
  readonly slots: number
  running: { readonly file: string; readonly end: number }[]
  waiting: string[]
  /** It was told END. */
  ended: boolean
  handed: string[]
  /** When it joins again. */
  back: number
}

export interface FakeGate {
  readonly seconds: ReadonlyMap<string, number>
  /** Slots of each pool shard and of each tests-only machine. */
  readonly pool: readonly number[]
  readonly machines: readonly number[]
  readonly may: (file: string) => boolean
  /** The gate held the machines for its plan and they never run anything. */
  readonly stayAway?: boolean
  /** A file a machine leaves open. */
  readonly leavesOpen?: (file: string) => boolean
  /** Each machine is lost this many seconds into the gate. */
  readonly lostAt?: number
  /** A machine whose run proved all of its files joins again this many seconds after it; without it: never. */
  readonly backAfter?: number
}

/** The gate's length in seconds, the files each side proved, and what each machine was handed in order. */
export function fakeClockGate(o: FakeGate) {
  const msOf = (f: string) => (o.seconds.get(f) ?? 0) * 1000
  const held: HeldMachines | null = o.machines.length
    ? { capacities: o.machines, may: o.may }
    : null
  const timings = new Map([...o.seconds.keys()].map(f => [f, msOf(f)]))
  const plan = planDynamicShards([...o.seconds.keys()], o.pool, timings, 0, held)
  const queue = createBatchDispatch([], plan.batches, async () => true)
  const runner = (machine: boolean, slots: number, waiting: readonly string[]): Runner => ({
    ...{ machine, slots, running: [], waiting: [...waiting], ended: false },
    ...{ handed: [...waiting], back: Infinity },
  })
  const all = [
    ...o.pool.map((slots, i) => runner(false, slots, plan.heads[i]?.files ?? [])),
    ...(o.stayAway ? [] : o.machines.map(slots => runner(true, slots, []))),
  ]
  const onPool: string[] = []
  const onMachines: string[] = []
  const left = new Set<string>()
  const busy = (r: Runner) => r.running.length + r.waiting.length > 0
  const next = (r: Runner): readonly string[] | null => {
    if (!r.machine)
      return queue.attach({ token: `t${queue.ledgers.length}`, logPath: '', host: '' })
    const others = all.filter(x => x.machine && x !== r && !x.ended).map(x => x.slots)
    const pool = all.filter(x => !x.machine && (busy(x) || !x.ended)).map(x => x.slots)
    const pays = paysNow({ queued: queue.pending(), pool, own: r.slots, others, msOf }, r.handed)
    return queue.takeLongest(f => o.may(f) && !left.has(f), pays, msOf)
  }
  let now = 0
  const step = () => {
    for (const r of all) {
      if (r.back <= now) Object.assign(r, { back: Infinity, ended: false })
      for (;;) {
        r.waiting.sort((a, b) => msOf(b) - msOf(a))
        for (const file of r.waiting.splice(0, r.slots - r.running.length))
          r.running.push({ file, end: now + msOf(file) })
        if (r.ended || r.waiting.length >= r.slots) break
        const files = next(r)
        if (!files) r.ended = true
        else {
          r.waiting.push(...files)
          r.handed.push(...files)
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
    if (all.some(x => !x.machine && !x.ended)) queue.giveBack([open])
    else all.push(runner(false, o.pool[0] ?? 1, open))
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
    const ends = all.flatMap(r => r.running.map(x => x.end))
    if (ends.length === 0) break
    const lost = o.lostAt !== undefined && o.lostAt * 1000 > now ? o.lostAt * 1000 : Infinity
    // One that comes back to an empty queue does not make the gate longer.
    const back = queue.pending().length ? all.map(r => r.back) : []
    now = Math.min(...ends, lost, ...back)
    for (const r of all) {
      const done = r.running.filter(x => x.end <= now).map(x => x.file)
      r.running = r.running.filter(x => x.end > now)
      if (!r.machine) onPool.push(...done)
      else if (now === lost && r.handed.length > 0) {
        const open = [...r.handed]
        Object.assign(r, { running: [], waiting: [], ended: true })
        settle(r, open)
      }
    }
  }
  return { seconds: now / 1000, onPool, onMachines, given, plan, queued: queue.pending().length }
}
