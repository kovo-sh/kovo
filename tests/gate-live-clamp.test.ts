/**
 * GATE-LIVE-CLAMP (a + b + c), deterministic and < 5 s:
 *   a. `createLiveSlotGovernor` sizes from current CPU use (/proc/stat busy-delta windows), not the decaying 1-minute
 *      load average, and damps window-to-window noise (EWMA + one-slot hysteresis band);
 *   b. `runUnitPool` pulls lookahead batches only up to the live allowance, leaving the rest with the source;
 *   c. `PoolTiming.blockedMs` splits into `liveClampMs` / `limitedMs` / `emptyQueueMs` while every existing
 *      `GATE_POOL_TIMING` field `merge-train-critpath.mts` parses stays;
 *   d. an auto-sized run's ceiling is core-based (`liveSlotCeiling`), so a load spike at start never limits it;
 *   e. GATE-SLOTS a: a landing gate is not clamped by the work it outranks, and shares the host slot pool with runners
 *      that see a smaller capacity without being held back by them; it queues like every other runner;
 *   f. SECOND-GATE-SLOTS a: a speculative gate gets the same rule, and a landing gate beside it comes first.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync, renameSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  BUSY_EWMA_ALPHA,
  CPU_SAMPLE_MS,
  type CpuProbe,
  createLiveSlotGovernor,
  type LoadSample,
  parseProcStatCpu,
  planDynamicTestSlots,
  readProcStatCpu,
  speculativeSlotTicks,
} from '../scripts/lib/dynamic-test-slots.mts'
import {
  openGateBatchSource,
  type PoolSchedule,
  type PoolTiming,
  type PoolUnit,
  runUnitPool,
  staticUnitSource,
} from '../scripts/lib/fast-test-file-stream.mts'
import { readPidLockHolder } from '../scripts/lib/pid-claim.mts'
import type { TestSlotCustody } from '../scripts/lib/test-slot-custody.mts'
import { heldSlots, runner, tempDir } from './helpers/host-slot-runner.ts'

const GIB = 1024 ** 3
const fast = (await import('../scripts/run-fast-tests.mjs' as string)) as {
  computeAdaptiveConcurrency(o: { nproc: number; load1: number; totalMemBytes: number }): number
  createLiveSlotSizer(o: {
    ceiling: number
    live: boolean
    probe: CpuProbe
  }): (inflight: number) => number
  liveSlotCeiling(o: { nproc: number; envSlots?: string; totalMemBytes: number }): number
}

type Result = { file: string; ok: boolean }
const sleep = (ms: number) => new Promise(res => setTimeout(res, ms))
const unit = (file: string, expectedMs = 1): PoolUnit => ({
  files: [file],
  expectedMs,
  affected: false,
})

/** A scripted host: each `window(busyCores)` advances the clock one sample window at that CPU use. */
function scriptedHost(cores: number, load1: number) {
  const JIFFIES = 100 * cores // one second of all cores
  let at = 0
  let times: LoadSample = { busy: 0, total: 0, outranked: 0 }
  let reads = 0
  const probe: CpuProbe = {
    cores: () => cores,
    cpuTimes: () => (reads++, times),
    load1: () => load1,
    now: () => at,
    reservedCores: () => 0,
  }
  return {
    probe,
    reads: () => reads,
    /** `outrankedCores`: how many of the busy cores this run outranks (a landing gate). */
    window(busyCores: number, outrankedCores = 0) {
      at += CPU_SAMPLE_MS
      times = {
        busy: times.busy + (busyCores / cores) * JIFFIES,
        total: times.total + JIFFIES,
        outranked: times.outranked + (outrankedCores / cores) * JIFFIES,
      }
    },
    advance(ms: number) {
      at += ms
    },
  }
}

test('a: an idle node under a decaying load1 spike leaves the floor after one window', () => {
  const host = scriptedHost(16, 30) // load1 30 on 16 cores: the stale spike
  const gov = createLiveSlotGovernor(14, host.probe)
  const warm = gov(2)
  assert.deepEqual([warm.source, warm.slots], ['load1-warmup', 2], 'only the seed reads load1')
  host.window(1.6) // 10% busy right now (2 of our own units)
  const live = gov(2)
  assert.equal(live.source, 'proc-stat')
  assert.equal(live.slots, 14, `idle CPU is not floor-pinned: ${JSON.stringify(live)}`)
  // Within a window the estimate is held: no extra /proc/stat read, same answer.
  const reads = host.reads()
  host.advance(CPU_SAMPLE_MS / 4)
  assert.equal(gov(3).slots, 14)
  assert.equal(host.reads(), reads)
  // Real pressure arrives: the governor follows within two windows (load1 would take a minute).
  host.window(16)
  const first = gov(2)
  host.window(16)
  const second = gov(2)
  assert.ok(first.slots < 14 && second.slots < first.slots, `${first.slots} -> ${second.slots}`)
  const smoothed = 1.6 + BUSY_EWMA_ALPHA * (16 - 1.6)
  const expected = planDynamicTestSlots({
    requested: 14,
    cores: 16,
    busyCores: smoothed + BUSY_EWMA_ALPHA * (16 - smoothed) - 2,
  }).slots
  assert.equal(second.slots, expected)
})

test('a: window-to-window noise does not flap the slot count', () => {
  // Busy cores straddling a free-core boundary: an undamped clamp flips 10 <-> 9 every window.
  const noisy = [6, 6.6, 5.9, 6.8, 6.1, 6.7, 6.0, 6.9, 6.2, 6.6]
  const raw = noisy.map(b => planDynamicTestSlots({ requested: 16, cores: 16, busyCores: b }).slots)
  assert.ok(new Set(raw).size > 1, `the raw clamp flaps: ${raw}`)
  const host = scriptedHost(16, 0)
  const gov = createLiveSlotGovernor(16, host.probe)
  gov(0)
  const held = noisy.map(b => (host.window(b), gov(0).slots))
  assert.deepEqual(new Set(held), new Set([10]), `held: ${held}`)

  // Wild alternation (2 <-> 14 busy cores): the raw swing is 12 slots, the governed one stays far narrower.
  const host2 = scriptedHost(16, 0)
  const gov2 = createLiveSlotGovernor(16, host2.probe)
  gov2(0)
  const swings = Array.from({ length: 12 }, (_, i) => (host2.window(i % 2 ? 14 : 2), gov2(0).slots))
  const tail = swings.slice(4)
  assert.ok(Math.max(...tail) - Math.min(...tail) <= 4, `governed: ${swings}`)
})

test('a: the pool own in-flight units count once; no procfs falls back to load1 deterministically', () => {
  const host = scriptedHost(8, 99)
  const gov = createLiveSlotGovernor(8, host.probe)
  gov(0)
  host.window(6) // six busy cores, all ours
  assert.equal(gov(6).slots, 8, 'a node busy only with this pool keeps every slot')
  const none: CpuProbe = {
    cores: () => 8,
    cpuTimes: () => null,
    load1: () => 10,
    now: () => 0,
    reservedCores: () => 0,
  }
  const fallback = createLiveSlotGovernor(8, none)
  assert.deepEqual([fallback(6).source, fallback(6).slots], ['load1-no-procfs', 4])
  assert.equal(readProcStatCpu(join(tmpdir(), `kovo-no-proc-${process.pid}`, 'stat')), null)
  assert.deepEqual(
    parseProcStatCpu('cpu  100 10 50 800 40 5 5 0 0 0\ncpu0 1 2 3 4 5 6 7 0 0 0\n'),
    { busy: 170, total: 1010 },
  )
  assert.throws(() => parseProcStatCpu('intr 1 2 3\n'), /malformed \/proc\/stat/)
})

test('e: a landing gate is not clamped by the work it outranks, and still is by the rest', () => {
  // The recorded node: 32 cores, 8 units of this gate, 13 cores of advisory + worker load, 4 of another gate.
  const settle = (outranked: number) => {
    const host = scriptedHost(32, 30)
    const gov = createLiveSlotGovernor(25, host.probe)
    gov(8)
    for (let i = 0; i < 8; i++) (host.window(8 + 13 + 4, outranked), gov(8))
    return gov(8)
  }
  const [landing, other] = [settle(13), settle(0)]
  assert.equal(other.slots, 15)
  assert.equal(other.discountedCores, 0)
  assert.equal(landing.slots, 25)
  assert.equal(Math.round(landing.discountedCores), 13)
  assert.equal(Math.round(landing.freeCores), 28, 'the other gate still counts')
  // Before the first window there is only load1, which names no slice: nothing is left out.
  const warm = createLiveSlotGovernor(25, scriptedHost(32, 30).probe)(0)
  assert.deepEqual([warm.source, warm.slots, warm.discountedCores], ['load1-warmup', 2, 0])
})

test('d: a load spike at start does not limit the run; a saturated host still shrinks it', () => {
  const host = { nproc: 32, totalMemBytes: 91 * GIB }
  assert.equal(fast.computeAdaptiveConcurrency({ ...host, load1: 40 }), 4, 'the old ceiling')
  const ceiling = fast.liveSlotCeiling(host)
  assert.equal(ceiling, 25)
  const { probe, window } = scriptedHost(32, 40) // load1 stays at the stale spike
  const slots = fast.createLiveSlotSizer({ ceiling, live: true, probe })
  window(12)
  assert.equal(slots(0), 20, 'the first read after setup is measured CPU, not the load1 seed')
  window(12)
  assert.equal(slots(12), 25, 'its own units are not outside load')
  for (let i = 0; i < 8; i++) {
    window(32)
    slots(2)
  }
  assert.equal(slots(2), 2, 'saturated by other work')
  const fixed = fast.createLiveSlotSizer({ ceiling: 7, live: false, probe })
  assert.equal(fixed(0), 7)
})

test('d: the ceiling is the host slot pool size, at most one job per 1.5 GiB RAM', () => {
  assert.equal(fast.liveSlotCeiling({ nproc: 32, totalMemBytes: 12 * GIB }), 8)
  assert.equal(fast.liveSlotCeiling({ nproc: 32, totalMemBytes: 2 * GIB }), 4)
  assert.equal(fast.liveSlotCeiling({ nproc: 32, envSlots: '6', totalMemBytes: 91 * GIB }), 6)
})

test('b: lookahead pulls stop at the live allowance, never the static ceiling', async () => {
  const pullsAt = async (allowance: number) => {
    let given = 0
    let release!: () => void
    const gate = new Promise<void>(res => (release = res))
    const schedule: PoolSchedule = { ceiling: 8, liveSlots: () => allowance, orderSeed: null }
    const ran: string[] = []
    const done = runUnitPool<PoolUnit, Result>({
      jobs: schedule,
      limited: { test: () => false, max: 8 },
      source: {
        next: async () =>
          given >= 40 ? null : { id: given, units: [unit(`tests/b-${given++}.test.ts`)] },
        settled: () => {},
        close: () => {},
      },
      run: async u => (ran.push(u.files[0]), await gate, { results: [], requeue: [] }),
      onFailure: { kind: 'run-all' },
    })
    await sleep(20)
    const pulled = given
    const started = ran.length
    release()
    await done
    assert.equal(ran.length, 40, 'every delivered unit still runs')
    return { pulled, started }
  }
  // Clamped to 2: two running + two queued; the other 36 one-file batches stay with the source.
  assert.deepEqual(await pullsAt(2), { pulled: 4, started: 2 })
  assert.deepEqual(await pullsAt(8), { pulled: 16, started: 8 }, 'unclamped lookahead unchanged')
})

/** busy + idle = slots x wall; idle and blocked partition into their causes (each rounded). */
function assertPartition(t: PoolTiming) {
  assert.equal(t.idleWorkerMs, t.waitBatchMs + t.drainMs + t.settleMs + t.blockedMs)
  assert.equal(t.blockedMs, t.liveClampMs + t.limitedMs + t.emptyQueueMs)
  assert.ok(Math.abs(t.busyWorkerMs + t.idleWorkerMs - t.slots * t.wallMs) <= 4, JSON.stringify(t))
}

async function timed(o: {
  units: PoolUnit[]
  schedule: PoolSchedule
  limitedMax: number
  run: (u: PoolUnit) => Promise<{ results: Result[]; requeue: PoolUnit[] }>
}): Promise<PoolTiming> {
  let timing: PoolTiming | null = null
  const base = staticUnitSource<Result>(o.units)
  await runUnitPool<PoolUnit, Result>({
    jobs: o.schedule,
    limited: { test: () => true, max: o.limitedMax },
    source: { ...base, close: (_s, tm) => void (timing = tm) },
    run: o.run,
    onFailure: { kind: 'run-all' },
  })
  assert.ok(timing)
  assertPartition(timing)
  return timing
}

const ok = (u: PoolUnit) => ({ results: [{ file: u.files[0], ok: true }], requeue: [] })

test('c: blocked time splits by cause against the live allowance', async () => {
  // Live clamp: 3 slots, allowance 1, two queued 40 ms units -> 2 slots x ~40 ms above the allowance.
  const clamp = await timed({
    units: [unit('tests/c-1.test.ts'), unit('tests/c-2.test.ts')],
    schedule: { ceiling: 3, liveSlots: () => 1, orderSeed: null },
    limitedMax: 3,
    run: async u => (await sleep(40), ok(u)),
  })
  assert.ok(clamp.liveClampMs >= 60, JSON.stringify(clamp))
  assert.ok(clamp.limitedMs + clamp.emptyQueueMs <= 5, JSON.stringify(clamp))

  // Limited cap: the allowance admits 2, the `limited` cap holds the queued unit -> limitedMs.
  const limited = await timed({
    units: [unit('tests/c-3.test.ts'), unit('tests/c-4.test.ts')],
    schedule: { ceiling: 2, liveSlots: () => 2, orderSeed: null },
    limitedMax: 1,
    run: async u => (await sleep(40), ok(u)),
  })
  assert.ok(limited.limitedMs >= 30, JSON.stringify(limited))
  assert.ok(limited.liveClampMs + limited.emptyQueueMs <= 5, JSON.stringify(limited))

  // Empty queue: the source is exhausted while a unit runs that later hands back a requeue.
  const requeued = unit('tests/c-6.test.ts')
  const empty = await timed({
    units: [unit('tests/c-5.test.ts')],
    schedule: { ceiling: 2, liveSlots: () => 2, orderSeed: null },
    limitedMax: 2,
    run: async u =>
      u === requeued
        ? ok(u)
        : (await sleep(40), { results: [{ file: u.files[0], ok: true }], requeue: [requeued] }),
  })
  assert.ok(empty.emptyQueueMs >= 30, JSON.stringify(empty))
  assert.ok(empty.liveClampMs + empty.limitedMs <= 5, JSON.stringify(empty))
})

test('c: GATE_POOL_TIMING keeps every critpath field and adds the blocked split', async t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-live-clamp-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const token = `clamp${process.pid}-1`
  const lines: string[] = []
  const hostSlots = {
    capacity: 21,
    minCapacity: 18,
    rank: {
      rule: 'landing',
      discountedCores: 6.5,
      maxDiscountedCores: 13,
      sharedCapacity: 14,
      minSharedCapacity: 6,
    },
  } as const
  const source = await openGateBatchSource<Result>({
    token,
    head: [unit('tests/c-head.test.ts')],
    headFiles: 1,
    plan: files => files.map(f => unit(f)),
    root,
    env: {},
    write: line => void lines.push(line),
    waitMs: null,
    hostSlots: () => hostSlots,
  })
  const inbox = join(root, '.kovo', 'gate-batches', token)
  mkdirSync(inbox, { recursive: true })
  writeFileSync(join(inbox, '1.tmp'), 'END\n')
  renameSync(join(inbox, '1.tmp'), join(inbox, '1'))
  await runUnitPool<PoolUnit, Result>({
    jobs: { ceiling: 2, liveSlots: () => 1, orderSeed: null },
    limited: { test: () => false, max: 2 },
    source,
    run: async u => (await sleep(5), ok(u)),
    onFailure: { kind: 'run-all' },
  })
  const line = lines.find(l => l.startsWith('GATE_POOL_TIMING '))
  assert.ok(line, lines.join('\n'))
  const rec = JSON.parse(line.slice('GATE_POOL_TIMING '.length)) as Record<string, unknown>
  const critpath = ['wallMs', 'busyWorkerMs', 'idleWorkerMs', 'waitBatchMs', 'drainMs', 'settleMs']
  for (const k of [...critpath, 'blockedMs', 'liveClampMs', 'limitedMs', 'emptyQueueMs'])
    assert.ok(typeof rec[k] === 'number' && Number.isFinite(rec[k]), `${k} in ${line}`)
  assert.equal(rec.token, token)
  assert.deepEqual(rec.hostSlots, hostSlots)
  assertPartition(rec as unknown as PoolTiming)
})

/** A landing gate that sees 21 of 25 slots beside a runner that sees 8 (13 cores of lower-priority load). */
const twoCapacities = (t: TestContext, dir: string, pid: number) => ({
  gate: runner(t, {
    ...{ dir, pid, slots: 25, reservedSlots: 8 },
    ...{ capacity: () => 21, sharedCapacity: () => 8 },
  }),
  check: runner(t, { dir, pid: pid + 1, slots: 25, reservedSlots: 0, capacity: () => 8 }),
})
const many = (n: number, custody: TestSlotCustody) =>
  Promise.all(Array.from({ length: n }, () => custody.acquire(1)))
const range = (from: number, to: number) => Array.from({ length: to - from }, (_, i) => from + i)
/** Resolves once runner `pid` waits as the host-wide head (`head-landing`: as the waiting landing gate). */
async function headIs(t: TestContext, dir: string, pid: number, head = 'head') {
  while (readPidLockHolder(join(dir, head)) !== pid) {
    t.signal.throwIfAborted()
    await new Promise(res => setImmediate(res))
  }
}

test('e: a landing gate takes its share as on any host, then the slots no other runner can use', async t => {
  const dir = join(tempDir(), 'test-slots')
  const o = { dir, slots: 25, capacity: () => 21 }
  const gate = runner(t, { ...o, pid: 910_010, reservedSlots: 8, sharedCapacity: () => 14 })
  const mine = await many(10, gate)
  assert.deepEqual(heldSlots(dir), range(0, 10))
  mine.push(...(await many(8, gate)))
  assert.deepEqual(heldSlots(dir), range(0, 18))
  mine[0].release()
  gate.releaseParked()
  const [next] = await many(1, gate)
  assert.equal(next.index, 18, 'slot 0 stays free for the others')
  for (const l of [...mine, next]) l.release()
})

test(
  'e: a check that waits first never holds a landing gate at its reservation',
  { timeout: 10_000 },
  async t => {
    const dir = join(tempDir(), 'test-slots')
    const { gate, check } = twoCapacities(t, dir, 910_020)
    const running = await many(8, check)
    const waiting = check.acquire(4)
    await headIs(t, dir, 910_021)
    const mine = await many(13, gate)
    assert.deepEqual(heldSlots(dir), range(0, 21), 'every slot the check cannot use')
    // The slots that come free below 8 are the waiter's, though the gate wants more.
    const extra = gate.acquire(1)
    for (const l of running.slice(0, 4)) l.release()
    const got = await waiting
    assert.ok(got.indices.every(i => i < 8))
    for (const l of [got, ...running.slice(4), ...mine]) l.release()
    ;(await extra).release()
  },
)

test(
  'e: a landing gate beyond its share keeps its place as the head',
  { timeout: 10_000 },
  async t => {
    const dir = join(tempDir(), 'test-slots')
    const { gate, check } = twoCapacities(t, dir, 910_030)
    const running = await many(1, check)
    const mine = await many(20, gate)
    const extra = gate.acquire(1)
    await headIs(t, dir, 910_030)
    let served = false
    const waiting = check.acquire(1).then(l => ((served = true), l))
    running[0].release()
    const last = await extra
    assert.deepEqual([last.index < 8, served], [true, false], "the freed slot is the gate head's")
    for (const l of [...mine, last]) l.release()
    ;(await waiting).release()
  },
)

test(
  'f: every slot a speculative gate frees goes to a waiting landing gate, down to its reservation',
  { timeout: 10_000 },
  async t => {
    const dir = join(tempDir(), 'test-slots')
    const o = { dir, slots: 25, reservedSlots: 8, capacity: () => 21, sharedCapacity: () => 8 }
    const spec = runner(t, { ...o, pid: 910_050, lane: 'speculative' })
    const landing = runner(t, { ...o, pid: 910_051, lane: 'landing' })
    const theirs = await many(21, spec)
    let served = false
    const extra = spec.acquire(1).then(l => ((served = true), l))
    await headIs(t, dir, 910_050)
    const reserved = many(8, landing)
    await headIs(t, dir, 910_051, 'head-reserved') // the four slots above both capacities were free
    for (const l of theirs.slice(0, 4)) l.release()
    const mine = await reserved
    const rest = many(9, landing)
    await headIs(t, dir, 910_051, 'head-landing')
    for (const l of theirs.slice(4, 13)) l.release()
    mine.push(...(await rest))
    assert.equal(served, false)
    theirs[13].release()
    const kept = await extra // below its reservation it claims like any gate
    for (const l of [kept, ...theirs.slice(14), ...mine]) l.release()
  },
)

test('f: the test children of a speculative gate do not clamp a landing gate', () => {
  let trees = new Map([
    [1, 100],
    [2, 100],
  ])
  const ticks = speculativeSlotTicks({
    holders: () => [1, 1, 2],
    isSpeculativeGate: pid => pid === 2,
    treeTicks: pids => new Map([...trees].filter(([pid]) => pids.has(pid))),
  })
  assert.equal(ticks(), 0, 'what it burnt before the run does not count')
  trees = new Map([
    [1, 900],
    [2, 350],
  ])
  assert.equal(ticks(), 250, 'only the speculative gate')
  trees = new Map()
  assert.equal(ticks(), 250)
})
