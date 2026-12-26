/**
 * Live capacity of the host test-slot pool: the pure plan on numbers recorded from a busy gate node, the smoothed
 * reading, real pid-claim pools whose capacity moves (hand-back, merge-gate reservation, two waiter classes), and the
 * CLI entry point. Hermetic temp slot dirs, < 5s.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { availableParallelism, loadavg, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test, type TestContext } from 'node:test'

import {
  CPU_SAMPLE_MS,
  type CpuTimes,
  createHostSlotCapacity,
  hostTestSlotCount,
  type HostSlotReading,
  hostTestSlots,
  main,
  type OutsideLoadProbe,
  planHostSlotCapacity,
  readProcStatCpu,
} from '../scripts/lib/dynamic-test-slots.mts'
import { procTreeTicks } from '../scripts/lib/proc-tree-cpu.mts'
import {
  createTestSlotCustody,
  type HostSlotPool,
  type TestSlotCustody,
} from '../scripts/lib/test-slot-custody.mts'
import { formatTestSlotStats } from '../scripts/run-fast-tests.mjs'
import { spawnAsync } from './helpers/spawn-async.ts'

const fast = (await import('../scripts/run-fast-tests.mjs' as string)) as {
  createTestSlotPool(o: {
    dir: string
    slots: number
    capacity?: () => number
    reservedSlots?: number
    pid?: number
    isAlive?: (pid: number) => boolean
  }): HostSlotPool & { releaseAll(): void }
  createHostTestSlotPool(env: NodeJS.ProcessEnv): TestSlotCustody | null
}
const ROOT = resolve(import.meta.dirname, '..')
const onLinux = { skip: existsSync('/proc/self/stat') ? false : 'needs procfs' }
const tick = () => new Promise(res => setTimeout(res, 30))

// Removed once every test's runners released their slots (per-test `after` hooks run before this file-level one).
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-slot-capacity-'))
  roots.push(dir)
  return dir
}

/** The recorded gate node: 32 CPUs under a 27-core quota, 29 busy, all 21 slots held. */
const CORES = 27
const CPUS = 32
const BUSY = 29
const HELD = 21

test('the recorded busy node offers fewer slots; an idle one keeps the ceiling', () => {
  const at = (outsideCores: number) => planHostSlotCapacity({ cores: CORES, outsideCores }).slots
  assert.equal(hostTestSlotCount({ nproc: CORES }), 21)
  assert.equal(at(BUSY - HELD * 1.22), 18, 'test children charged at the 1.22-core estimate')
  assert.equal(at(BUSY - 14), 6, 'every gate process together burnt 14 cores')
  assert.equal(at(0), 21)
  assert.equal(at(0.5), 21, 'background noise inside the unshared fifth costs nothing')
  assert.equal(at(CPUS), 4, 'the heaviest child still fits a saturated node')
  assert.equal(planHostSlotCapacity({ cores: 2, outsideCores: 9 }).slots, 1)
  assert.throws(() => at(Number.NaN), RangeError)
  assert.equal(hostTestSlotCount({ nproc: CORES, envSlots: '40' }), 40, 'operator override')
})

test('the live reading scales by the CPUs /proc/stat covers, ignores one-slot noise and recovers', () => {
  let now = 0
  let times: CpuTimes = { busy: 0, total: 0 }
  const probe: OutsideLoadProbe = {
    cores: () => CORES,
    statCores: () => CPUS,
    cpuTimes: () => times,
    load1: () => 0,
    now: () => now,
  }
  const read = createHostSlotCapacity(probe)
  const window = (outside: number) => {
    now += CPU_SAMPLE_MS
    times = { busy: times.busy + outside * 100, total: times.total + CPUS * 100 }
    return read()
  }
  assert.equal(window(1).slots, 21, 'a one-slot dip never shrinks the pool')
  const busy = Array.from({ length: 8 }, () => window(BUSY - 14)).at(-1)
  assert.ok(busy?.kind === 'live' && busy.source === 'proc-stat')
  assert.ok(Math.abs(busy.outsideCores - 15) < 0.1, `cores, not quota shares: ${busy.outsideCores}`)
  assert.ok(busy.slots <= 7, `${busy.slots}`)
  const idle = Array.from({ length: 8 }, () => window(0)).at(-1)
  assert.equal(idle?.slots, 21)
})

/** One runner (its own pid) over a shared slot dir whose capacity the test moves. */
function runner(
  t: TestContext,
  o: { dir: string; pid: number; slots: number; reservedSlots: number; capacity: () => number },
) {
  const pool = fast.createTestSlotPool({ ...o, isAlive: () => true })
  const custody = createTestSlotCustody(pool)
  t.after(() => {
    custody.releaseParked()
    pool.releaseAll()
  })
  return custody
}
const heldSlots = (dir: string): number[] =>
  readdirSync(dir)
    .flatMap(n => (n.startsWith('slot-') && !n.endsWith('.tmp') ? [Number(n.slice(5))] : []))
    .sort((a, b) => a - b)

test('a shrunken capacity takes back slots as units finish, and never a running one', async t => {
  const dir = join(tempDir(), 'test-slots')
  let capacity = 6
  const a = runner(t, { dir, pid: 910_001, slots: 6, reservedSlots: 0, capacity: () => capacity })
  const leases = await Promise.all(Array.from({ length: 6 }, () => a.acquire(1)))
  capacity = 4
  assert.deepEqual(heldSlots(dir), [0, 1, 2, 3, 4, 5], 'held slots are never revoked')
  for (const l of leases) l.release()
  assert.deepEqual(heldSlots(dir), [0, 1, 2, 3], 'only slots below the capacity stay parked')
  const again = await Promise.all(Array.from({ length: 4 }, () => a.acquire(1)))
  let fifth = false
  const more = a.acquire(1).then(l => ((fifth = true), l))
  await tick()
  assert.equal(fifth, false)
  capacity = 6
  ;(await more).release()
  for (const l of again) l.release()
  const line = formatTestSlotStats(a.stats())
  assert.match(line ?? '', /^test-slots: \d+\/11 child spawn\(s\) waited for a host slot \(/)
  assert.match(line ?? '', /; 6 slot\(s\) in .*; live capacity 6 \(min 4\); /)
})

test('a merge gate reaches its reservation past a full shared capacity and its waiting head', async t => {
  const dir = join(tempDir(), 'test-slots')
  const capacity = () => 4
  const shared = { dir, slots: 12, reservedSlots: 0, capacity }
  const advisory = runner(t, { ...shared, pid: 910_002 })
  const waiter = runner(t, { ...shared, pid: 910_003 })
  const gate = runner(t, { ...shared, pid: 910_004, reservedSlots: 8 })
  const running = await Promise.all(Array.from({ length: 4 }, () => advisory.acquire(1)))
  let waiterServed = false
  const waiting = waiter.acquire(4).then(l => ((waiterServed = true), l))
  await tick()
  const mine = await Promise.all([gate.acquire(4), ...[1, 2, 3, 4].map(() => gate.acquire(1))])
  assert.equal(heldSlots(dir).length, 12, 'eight reserved slots beside four shared ones')
  let ninth = false
  const extra = gate.acquire(1).then(l => ((ninth = true), l))
  await tick()
  assert.deepEqual(
    [waiterServed, ninth],
    [false, false],
    'above the reservation the capacity binds',
  )
  for (const l of running) l.release()
  const served = await waiting
  assert.equal(served.weight, 4, 'the shared head is served once the shared slots drain')
  served.release()
  for (const l of mine) l.release()
  ;(await extra).release()
})

test('a gate inside its reservation yields shared slots to a waiting runner instead of retaking them', async t => {
  const dir = join(tempDir(), 'test-slots')
  const shared = { dir, slots: 12, capacity: () => 4 }
  const gate = runner(t, { ...shared, pid: 910_005, reservedSlots: 8 })
  const other = runner(t, { ...shared, pid: 910_006, reservedSlots: 0 })
  const first = await Promise.all(Array.from({ length: 4 }, () => gate.acquire(1)))
  assert.deepEqual(heldSlots(dir), [0, 1, 2, 3])
  const waiting = other.acquire(4)
  await tick()
  for (const l of first) l.release()
  const next = await Promise.all(Array.from({ length: 4 }, () => gate.acquire(1)))
  const got = await waiting
  assert.deepEqual([...got.indices].sort(), [0, 1, 2, 3])
  assert.ok(next.every(l => l.index >= 4))
  got.release()
  for (const l of next) l.release()
})

test('procTreeTicks counts each process once, for its nearest root', onLinux, () => {
  const me = process.pid
  const own = (roots: number[]) => procTreeTicks(new Set(roots)).get(me) ?? 0
  const before = own([me])
  // Burn until the tree shows it (USER_HZ ticks of 10 ms), however little of a loaded host's CPU this process gets.
  const until = performance.now() + 10_000
  while (own([me]) - before < 5 && performance.now() < until);
  assert.ok(own([me]) - before >= 5, 'CPU burnt by the holder shows up in its tree')
  const parentOnly = procTreeTicks(new Set([process.ppid])).get(process.ppid) ?? 0
  const split = procTreeTicks(new Set([process.ppid, me]))
  assert.ok(parentOnly >= before, 'a child is charged to its slot-holding ancestor')
  assert.ok(split.has(me) && split.has(process.ppid), 'nested roots split the tree')
  assert.equal(procTreeTicks(new Set()).size, 0)
})

test('the CLI prints the live host pool; KOVO_TEST_SLOTS fixes it', onLinux, async t => {
  // The CLI sleeps one CPU window between its two readings. Only that clock is moved: /proc/stat stays the host's own.
  const realNow = performance.now.bind(performance)
  let skipped = 0
  t.mock.method(performance, 'now', () => realNow() + skipped)
  t.mock.timers.enable({ apis: ['setTimeout'] })
  let out = ''
  const running = main(['--requested', '21'], s => (out += s))
  const opened = readProcStatCpu()!.total
  while (readProcStatCpu()!.total === opened) await new Promise(res => setImmediate(res))
  skipped = CPU_SAMPLE_MS
  t.mock.timers.tick(CPU_SAMPLE_MS)
  const code = await running
  assert.equal(code, 0)
  const { hostPool } = JSON.parse(out) as { hostPool: HostSlotReading }
  if (hostPool.kind === 'live') {
    assert.equal(hostPool.source, 'proc-stat')
    assert.ok(hostPool.slots >= 1 && hostPool.slots <= hostPool.ceiling)
  }
  const fixed = hostTestSlots({ KOVO_CACHE_DIR: tempDir(), KOVO_TEST_SLOTS: '3' })
  assert.deepEqual([fixed.slots, fixed.read()], [3, { kind: 'operator', slots: 3 }])
  const gate = hostTestSlots({ KOVO_CACHE_DIR: tempDir(), KOVO_MERGE_GATE: '1' })
  assert.equal(gate.reservedSlots, Math.min(gate.slots, 8))
})

test(
  'dead slot claims (runners killed before release) hold no slot and never discount the host load',
  onLinux,
  () => {
    const dead = 4_194_305 // above Linux PID_MAX_LIMIT (2^22): no live process can hold it
    const dir = join(tempDir(), 'test-slots')
    mkdirSync(dir)
    const claims = 1024 // far above any load average, so counting them as holders would zero the outside load
    for (let i = 0; i < claims; i++) writeFileSync(join(dir, `slot-${i}`), `${dead}\n`)
    const pool = hostTestSlots({ KOVO_CACHE_DIR: dirname(dir) })
    const r = pool.read() // inside the first CPU window: the load1 warmup reading
    const load1 = loadavg()[0]
    assert.ok(r.kind === 'live' && r.source === 'load1-warmup', JSON.stringify(r))
    assert.ok(Math.abs(r.outsideCores - load1) < 0.5, `outside ${r.outsideCores} vs load1 ${load1}`)
  },
)

// A runner nested in a plain `node --test` suite (worker-self-check.sh, a shell) leaves the host's shared resources to
// the outer run, as in the gate, whose hermetic suites carry a sandboxed cache dir. It used to queue on the host pool,
// past its caller's 60 s cap on a busy node.
test('a nested runner finishes while every host slot is held, and leaves the inherited compile cache alone', async t => {
  const home = mkdtempSync(join(tmpdir(), 'nested-runner-'))
  const slots = hostTestSlotCount({ nproc: availableParallelism() })
  const pool = fast.createTestSlotPool({ dir: join(home, '.cache/kovo/test-slots'), slots })
  t.after(() => {
    pool.releaseAll()
    rmSync(home, { recursive: true, force: true })
  })
  const suites = join(home, 'tests')
  const compileCache = join(home, 'compile-cache')
  for (const d of [suites, compileCache]) mkdirSync(d)
  writeFileSync(
    join(suites, 'one.test.ts'),
    "import { test } from 'node:test'\ntest('ok', () => {})\n",
  )

  assert.equal((await pool.acquire(slots)).indices.length, slots, 'every host slot is held')

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: home,
    NODE_TEST_CONTEXT: 'child-v8', // what a plain `node --test` hands its suites
    NODE_COMPILE_CACHE: compileCache,
    KOVO_FAST_TEST_TIMINGS: '0',
  }
  for (const key of ['KOVO_CACHE_DIR', 'KOVO_TEST_SLOTS', 'KOVO_FAST_TEST_COMPILE_CACHE'])
    delete env[key]
  const args = ['--suites-only', '--json', '--jobs', '1', '--tests-dir', suites]
  const res = await spawnAsync(t, 'bash', [join(ROOT, 'scripts/run-fast-tests.sh'), ...args], {
    cwd: ROOT,
    env,
    signal: AbortSignal.any([t.signal, AbortSignal.timeout(20_000)]),
  })
  assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
  assert.equal(JSON.parse(res.stdout).ok, true)
  assert.equal(existsSync(join(compileCache, '.kovo-prune.stamp')), false, 'no host-wide prune')
})

test('only a nested runner without its own cache dir skips the host slot pool', t => {
  const home = mkdtempSync(join(tmpdir(), 'nested-runner-pool-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  assert.equal(fast.createHostTestSlotPool({ HOME: home, NODE_TEST_CONTEXT: 'child-v8' }), null)
  assert.notEqual(
    fast.createHostTestSlotPool({ HOME: home }),
    null,
    'a top-level runner is metered',
  )
  const sandboxed = { HOME: home, NODE_TEST_CONTEXT: 'child-v8', KOVO_CACHE_DIR: join(home, 'c') }
  assert.notEqual(
    fast.createHostTestSlotPool(sandboxed),
    null,
    'a sandboxed cache dir has its own pool',
  )
})
