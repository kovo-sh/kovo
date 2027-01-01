/**
 * Live capacity of the host test-slot pool: the pure plan on numbers recorded from a busy gate node, the smoothed
 * reading, the load a landing gate leaves out (lane detection, slice metering, fallback), real pid-claim pools whose
 * capacity moves (hand-back, merge-gate reservation, two waiter classes), and the CLI entry point. How a landing gate
 * shares the pool with runners that see fewer slots: tests/gate-live-clamp.test.ts. Hermetic temp slot dirs, < 5s.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { availableParallelism, loadavg, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'

import {
  CPU_SAMPLE_MS,
  createHostSlotCapacity,
  createOutrankedCpu,
  GATE_SCOPE_CPU_WEIGHT,
  gateCpuRank,
  hostTestSlotCount,
  type HostSlotReading,
  hostTestSlots,
  type LoadSample,
  main,
  type OutsideLoadProbe,
  outsideLoadProbe,
  planHostSlotCapacity,
  readProcStatCpu,
} from '../scripts/lib/dynamic-test-slots.mts'
import { procTreeTicks } from '../scripts/lib/proc-tree-cpu.mts'
import type { TestSlotCustody } from '../scripts/lib/test-slot-custody.mts'
import {
  GATES_CPU_WEIGHT,
  KOVO_CHILD_SLICE_WEIGHTS,
} from '../scripts/lib/worker-memcap-proportional.mts'
import { formatTestSlotStats } from '../scripts/run-fast-tests.mjs'
import { createTestSlotPool, heldSlots, runner, tempDir, tick } from './helpers/host-slot-runner.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const fast = (await import('../scripts/run-fast-tests.mjs' as string)) as {
  createHostTestSlotPool(env: NodeJS.ProcessEnv): TestSlotCustody | null
}
const ROOT = resolve(import.meta.dirname, '..')
/** For the one case that reads `/proc/stat` itself. */
const onLinux = { skip: existsSync('/proc/stat') ? false : 'needs /proc/stat' }

/** The recorded gate node: 32 CPUs under a 27-core quota, 29 busy, all 21 slots held. */
const CORES = 27
const CPUS = 32
const BUSY = 29
const HELD = 21

test('the recorded busy node offers fewer slots; an idle one keeps the ceiling', () => {
  const plan = (cores: number, outsideCores: number) =>
    planHostSlotCapacity({ system: 'linux', cores, outsideCores }).slots
  const at = (outsideCores: number) => plan(CORES, outsideCores)
  assert.equal(hostTestSlotCount({ nproc: CORES }), 21)
  assert.equal(at(BUSY - HELD * 1.22), 18, 'test children charged at the 1.22-core estimate')
  assert.equal(at(BUSY - 14), 6, 'every gate process together burnt 14 cores')
  assert.equal(at(0), 21)
  assert.equal(at(0.5), 21, 'background noise inside the unshared fifth costs nothing')
  assert.equal(at(CPUS), 4, 'the heaviest child still fits a saturated node')
  assert.equal(plan(2, 9), 1)
  assert.throws(() => at(Number.NaN), RangeError)
  assert.equal(hostTestSlotCount({ nproc: CORES, envSlots: '40' }), 40, 'operator override')
})

test('a Mac takes outside load from all its cores, up to the same ceiling', () => {
  const at = (system: 'linux' | 'darwin', outsideCores: number) =>
    planHostSlotCapacity({ system, cores: 10, outsideCores }).slots
  assert.deepEqual([at('darwin', 2), at('linux', 2)], [8, 6])
  assert.deepEqual([at('darwin', 0), at('darwin', 5)], [8, 5])
  assert.equal(at('darwin', 10), 4, 'the heaviest child still fits a saturated Mac')

  // The same through the live reading: ten windows of 2 busy cores.
  const live = (system: 'linux' | 'darwin') => {
    let windows = 0
    const read = createHostSlotCapacity({
      ...{ system, cores: () => 10, statCores: () => 10, load1: () => 0 },
      cpuTimes: () => ({ busy: windows * 200, total: windows * 1000, outranked: 0 }),
      now: () => windows * CPU_SAMPLE_MS,
    })
    for (; windows < 10; windows++) read()
    return read().slots
  }
  assert.deepEqual([live('darwin'), live('linux')], [8, 6])
})

test('the live reading scales by the CPUs /proc/stat covers, ignores one-slot noise and recovers', () => {
  let now = 0
  let times: LoadSample = { busy: 0, total: 0, outranked: 0 }
  const probe: OutsideLoadProbe = {
    system: 'linux',
    cores: () => CORES,
    statCores: () => CPUS,
    cpuTimes: () => times,
    load1: () => 0,
    now: () => now,
  }
  const read = createHostSlotCapacity(probe)
  const window = (outside: number) => {
    now += CPU_SAMPLE_MS
    times = { busy: times.busy + outside * 100, total: times.total + CPUS * 100, outranked: 0 }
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

/** One host whose outside load is scripted; `outranked` is the part a landing gate ranks above. */
function scriptedOutside() {
  let now = 0
  let times: LoadSample = { busy: 0, total: 0, outranked: 0 }
  const probe = (landing: boolean): OutsideLoadProbe => ({
    system: 'linux',
    cores: () => CPUS,
    statCores: () => CPUS,
    cpuTimes: () => (landing ? times : { ...times, outranked: 0 }),
    load1: () => 0,
    now: () => now,
  })
  const window = (outside: number, outranked: number) => {
    now += CPU_SAMPLE_MS
    times = {
      busy: times.busy + outside * 100,
      total: times.total + CPUS * 100,
      outranked: times.outranked + outranked * 100,
    }
  }
  return { probe, window }
}

test('a landing gate keeps the slots lower-priority load takes from every other runner', () => {
  const host = scriptedOutside()
  const gate = createHostSlotCapacity(host.probe(true))
  const plain = createHostSlotCapacity(host.probe(false))
  const read = () => {
    const [g, p] = [gate(), plain()]
    assert.ok(g.kind === 'live' && p.kind === 'live')
    assert.equal(g.sharedSlots, p.slots, 'the gate knows exactly the capacity the others see')
    assert.ok(g.slots >= p.slots, `${g.slots} < ${p.slots}`)
    assert.equal(p.sharedSlots, p.slots)
    assert.equal(p.discountedCores, 0)
    return { g, p }
  }
  for (const [outside, lower] of [
    [3, 1],
    [19, 12],
    [2, 2],
    [9, 9.5],
    [16, 3],
    [0, 0],
  ] as const) {
    host.window(outside, lower)
    read()
  }
  for (let i = 0; i < 10; i++) (host.window(4 + 13, 13), read())
  const { g, p } = read()
  // 25.6 - 17 and 25.6 - 4 cores, each at most one slot above (the hysteresis band).
  assert.ok(p.slots >= 8 && p.slots <= 9, `${p.slots}`)
  assert.ok(
    g.slots >= 21 && g.slots <= 22,
    `load the gate does not outrank still counts: ${g.slots}`,
  )
  assert.equal(Math.round(g.discountedCores), 13)
})

test('a lower-priority runner that holds test slots is discounted once, not twice', () => {
  let node = { busy: 0, total: 0 }
  let lower = 0
  let trees = new Map([
    [1, 0],
    [2, 0],
  ])
  const probe = outsideLoadProbe(
    {
      nodeTimes: () => node,
      holders: () => [1, 1, 2],
      treeTicks: () => trees,
      inOutrankedSlice: pid => pid === 1,
    },
    { ticks: () => lower },
  )
  probe.cpuTimes()
  // An advisory runner burns 500 ticks in its slots and 200 beside them, this gate 800, another gate 100.
  node = { busy: 1600, total: 3200 }
  lower = 700
  trees = new Map([
    [1, 500],
    [2, 800],
  ])
  assert.deepEqual(probe.cpuTimes(), { busy: 300, total: 3200, outranked: 200 })
})

/** A cgroup tree with one gate scope of `scopeWeight` in kovo-gates.slice. */
function cgroupTree(scopeWeight: number | null) {
  const root = tempDir()
  const kovo = '/user.slice/user@1.service/kovo.slice'
  const own = `${kovo}/kovo-gates.slice/run-1.scope`
  const put = (path: string, file: string, text: string) => {
    mkdirSync(join(root, path), { recursive: true })
    writeFileSync(join(root, path, file), text)
  }
  put(own, 'cgroup.procs', '')
  put(`${kovo}/kovo-gates.slice`, 'cpu.weight', `${GATES_CPU_WEIGHT}\n`)
  if (scopeWeight !== null) put(own, 'cpu.weight', `${scopeWeight}\n`)
  const usage = (slice: string, sec: number) =>
    put(`${kovo}/${slice}`, 'cpu.stat', `usage_usec ${sec * 1e6}\nuser_usec 1\n`)
  const rank = (env: NodeJS.ProcessEnv = { KOVO_MERGE_GATE: '1' }, path = own) =>
    gateCpuRank({ ...env, KOVO_CGROUP_ROOT: root }, () => `0::${path}\n`)
  return { root, kovo, usage, rank }
}

test('only a merge gate in a gate lane outranks lower-priority work', () => {
  const landing = cgroupTree(GATE_SCOPE_CPU_WEIGHT.landing)
  assert.deepEqual(landing.rank(), {
    ...{ kind: 'ranked', lane: 'landing' },
    kovoDir: join(landing.root, landing.kovo),
  })
  assert.equal(landing.rank({ KOVO_GATE_SHARD_CHILD: '1' }).kind, 'ranked')
  const second = cgroupTree(GATE_SCOPE_CPU_WEIGHT.speculative).rank()
  assert.equal(second.kind === 'ranked' && second.lane, 'speculative')
  assert.deepEqual(landing.rank({}), { kind: 'none' }, 'no merge gate')
  const why = (r: ReturnType<typeof gateCpuRank>) => (r.kind === 'unranked' ? r.why : r.kind)
  assert.equal(why(cgroupTree(100).rank()), 'no gate lane has cpu.weight=100')
  assert.equal(why(cgroupTree(null).rank()), 'cgroup unreadable: ENOENT')
  const elsewhere = `${landing.kovo}/kovo-advisory.slice/run-2.scope`
  assert.equal(why(landing.rank(undefined, elsewhere)), 'not in kovo-gates.slice')
  assert.equal(why(landing.rank(undefined, '/')), 'not in kovo-gates.slice')
  writeFileSync(join(landing.root, landing.kovo, 'kovo-gates.slice', 'cpu.weight'), '100\n')
  assert.equal(why(landing.rank()), 'kovo-gates.slice cpu.weight=100')
})

test('the scope weights are the ones the lane helper sets, and advisory has neither', async t => {
  const plan = async (lane: string) => {
    const helper = join(ROOT, 'scripts/lib/gate-priority-lane.sh')
    const { stdout } = await spawnAsync(t, 'bash', [helper, '--plan', lane], {
      cwd: ROOT,
      signal: t.signal,
    })
    return / slice=(\S+) .* CPUWeight=(\d+) /.exec(stdout)?.slice(1)
  }
  for (const [lane, weight] of Object.entries(GATE_SCOPE_CPU_WEIGHT))
    assert.deepEqual(await plan(lane), ['kovo-gates.slice', String(weight)])
  assert.equal((await plan('advisory'))?.[0], 'kovo-advisory.slice')
  const lighter = KOVO_CHILD_SLICE_WEIGHTS.filter(w => w.slice !== 'kovo-gates.slice')
  assert.ok(lighter.every(w => w.CPUWeight < GATES_CPU_WEIGHT))
})

test('the outranked slices are metered from the first sample, across a slice that comes and goes', () => {
  const tree = cgroupTree(GATE_SCOPE_CPU_WEIGHT.landing)
  tree.usage('kovo-workers.slice', 1000)
  const cpu = createOutrankedCpu(tree.rank())
  assert.equal(
    cpu.ticks(),
    0,
    'history before the run does not count; the advisory slice does not exist',
  )
  tree.usage('kovo-workers.slice', 1003)
  tree.usage('kovo-advisory.slice', 2)
  tree.usage('kovo-bench.slice', 50)
  assert.equal(cpu.ticks(), 500, '3 s + 2 s; containers are never left out')
  tree.usage('kovo-workers.slice', 1) // systemd dropped the slice and made it again
  assert.equal(cpu.ticks(), 600)
  writeFileSync(join(tree.root, tree.kovo, 'kovo-workers.slice', 'cpu.stat'), 'garbage\n')
  assert.equal(cpu.failure(), null)
  assert.equal(cpu.ticks(), 600)
  assert.equal(cpu.failure(), 'slice cpu.stat: cpu.stat without usage_usec')
  tree.usage('kovo-workers.slice', 9)
  assert.equal(cpu.ticks(), 600, 'all load counts from the failure on')
  assert.equal(createOutrankedCpu({ kind: 'none' }).ticks(), 0)
})

test('a merge gate says which rule its capacity followed; other runs say nothing', () => {
  const env = () => ({ KOVO_CACHE_DIR: tempDir(), KOVO_MERGE_GATE: '1' })
  const tree = cgroupTree(GATE_SCOPE_CPU_WEIGHT.landing)
  const landing = hostTestSlots(env(), tree.rank())
  landing.read()
  assert.notEqual(landing.sharedCapacity, null)
  assert.equal(landing.rankStats()?.rule, 'landing')
  const speculative = hostTestSlots(env(), cgroupTree(GATE_SCOPE_CPU_WEIGHT.speculative).rank())
  assert.deepEqual(
    [speculative.lane, speculative.rankStats()?.rule],
    ['speculative', 'speculative'],
  )
  const unproven = hostTestSlots(env(), cgroupTree(100).rank())
  assert.deepEqual([unproven.sharedCapacity, unproven.lane], [null, null])
  assert.deepEqual(unproven.rankStats(), {
    rule: 'all-load-counts',
    why: 'no gate lane has cpu.weight=100',
  })
  const plain = hostTestSlots({ KOVO_CACHE_DIR: tempDir() })
  assert.deepEqual([plain.sharedCapacity, plain.rankStats()], [null, null])
  const fixed = hostTestSlots({ ...env(), KOVO_TEST_SLOTS: '3' }, tree.rank())
  assert.deepEqual([fixed.sharedCapacity, fixed.rankStats()], [null, null])

  const stats = {
    ...{ waited: 1, acquisitions: 2, waitedMs: 0, maxWaitMs: 0, slots: 25, dir: '/d', heavy: 0 },
    ...{ maxWeight: 1, watchErrors: 0, capacity: 21, minCapacity: 18, hostClaims: 2 },
  }
  const line = (rank: ReturnType<typeof landing.rankStats>) =>
    formatTestSlotStats({ ...stats, rank })
  assert.match(
    line({
      ...{ rule: 'landing', discountedCores: 6.5, maxDiscountedCores: 13 },
      ...{ sharedCapacity: 14, minSharedCapacity: 6 },
    }) ?? '',
    /; live capacity 21 \(min 18\); landing gate: 6\.5 core\(s\) .* \(max 13\), capacity 14 \(min 6\) with them; 2 host/,
  )
  assert.match(
    line(unproven.rankStats()) ?? '',
    /\(min 18\); no merge-gate capacity: no gate lane has cpu\.weight=100; 2 host/,
  )
  assert.equal(line(null), formatTestSlotStats(stats))
})

test('procTreeTicks counts each process once, for its nearest root', () => {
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

test('dead slot claims (runners killed before release) hold no slot and never discount the host load', () => {
  const dead = 4_194_305 // above Linux PID_MAX_LIMIT (2^22) and macOS PID_MAX (99999): no live process can hold it
  const dir = join(tempDir(), 'test-slots')
  mkdirSync(dir)
  const claims = 1024 // far above any load average, so counting them as holders would zero the outside load
  for (let i = 0; i < claims; i++) writeFileSync(join(dir, `slot-${i}`), `${dead}\n`)
  const pool = hostTestSlots({ KOVO_CACHE_DIR: dirname(dir) })
  const r = pool.read() // inside the first CPU window: the load1 warmup reading
  const load1 = loadavg()[0]
  assert.ok(r.kind === 'live' && r.source === 'load1-warmup', JSON.stringify(r))
  assert.ok(Math.abs(r.outsideCores - load1) < 0.5, `outside ${r.outsideCores} vs load1 ${load1}`)
})

// A runner nested in a plain `node --test` suite (worker-self-check.sh, a shell) leaves the host's shared resources to
// the outer run, as in the gate, whose hermetic suites carry a sandboxed cache dir. It used to queue on the host pool,
// past its caller's 60 s cap on a busy node.
test('a nested runner finishes while every host slot is held, and leaves the inherited compile cache alone', async t => {
  const home = mkdtempSync(join(tmpdir(), 'nested-runner-'))
  const slots = hostTestSlotCount({ nproc: availableParallelism() })
  const pool = createTestSlotPool({ dir: join(home, '.cache/kovo/test-slots'), slots })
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
