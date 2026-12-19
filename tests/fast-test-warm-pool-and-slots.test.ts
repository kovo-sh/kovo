/**
 * Warm forked worker pool as the fast-test default executor (`scripts/lib/fast-test-worker-pool.mts` +
 * `fast-test-runner-driver.mts`, wired in `scripts/run-fast-tests.sh`) and GATE-SLOTS-6 a live slot sizing:
 *   - admission (`warmEligibility`): only driver-contained static mutations go warm; `@isolated`, `kernel-*` (R3-05),
 *     `sim/`, module env profiles and uncontained globals stay isolated;
 *   - driver contract: per-file hermetic TMPDIR / KOVO_DATA_DIR (fresh, removed after), isolated-run TAP parity,
 *     `process.cpuUsage()` delta, test-runner identity (execArgv `--test`, argv[1] = file), the `process.exit` /
 *     `process.exitCode` trap, and leaked-handle recycling;
 *   - live slots: `createLiveSlotSizer` + `runUnitPool` re-size per unit start; `KOVO_TEST_ORDER_SEED` tie order;
 *   - `fs.watch` slot wakeup: a cross-runner release wakes a waiter with no poll;
 *   - real process: `run-fast-tests.sh` routes warm, settles trap hits and the red warm fallback isolated (exit 0),
 *     a real failure stays red, and `KOVO_WARM_POOL=0` runs the isolated reference path.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { CpuProbe } from '../scripts/lib/dynamic-test-slots.mts'
import { runUnitPool, type PoolUnit } from '../scripts/lib/fast-test-file-stream.mts'
import {
  createWarmRunnerPool,
  spawnIsolatedFastTest,
  type WarmAdmissionFacts,
  warmEligibility,
  type WarmFileResult,
} from '../scripts/lib/fast-test-worker-pool.mts'
import { parseTapOutput } from '../scripts/runtime-profile.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUN_FAST_TESTS = join(ROOT, 'scripts', 'run-fast-tests.sh')
type SlotLease = { release: () => number }
type SlotPool = {
  acquire: (weight?: number) => Promise<SlotLease>
  stats: () => { watchErrors: number }
}
const R = (await import(pathToFileURL(join(ROOT, 'scripts', 'run-fast-tests.mjs')).href)) as {
  createLiveSlotSizer(o: {
    ceiling: number
    live: boolean
    probe: CpuProbe
  }): (inflight: number) => number
  createTestSlotPool(o: {
    dir: string
    slots: number
    pid: number
    isAlive: (pid: number) => boolean
    sleep: (ms: number) => Promise<void>
  }): SlotPool
}

function tempDir(t: TestContext, tag: string): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-${tag}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const HEADER =
  "import { test, describe, it, after } from 'node:test'\nimport assert from 'node:assert/strict'\n"

test('warmEligibility admits only driver-contained mutations; kernel, @isolated, sim and uncontained stay isolated', () => {
  const base: WarmAdmissionFacts = {
    file: 'tests/a.test.ts',
    uiTier: false,
    isolatedHeader: false,
    isolatePath: null,
    kernelOrCritical: false,
    learnedIsolate: false,
    moduleEnvProfile: '',
    mutations: [],
  }
  const kind = (over: Partial<WarmAdmissionFacts>) => {
    const v = warmEligibility({ ...base, ...over })
    return v.kind === 'warm' ? 'warm' : v.reason
  }
  assert.equal(
    kind({ mutations: ['root-hook', 'process.exit', 'process.env-assign', 'timing-sensitive'] }),
    'warm',
  )
  assert.equal(kind({ mutations: ['root-hook', 'globalThis-assign'] }), 'global:globalThis-assign')
  assert.equal(kind({ mutations: ['test-hook-override'] }), 'global:test-hook-override')
  assert.equal(kind({ isolatedHeader: true }), 'header:@isolated')
  assert.equal(kind({ file: 'tests/kernel-parity-pin.test.ts' }), 'kernel-or-critical')
  assert.equal(kind({ kernelOrCritical: true }), 'kernel-or-critical')
  assert.equal(kind({ isolatePath: 'sim/' }), 'path:sim/')
  assert.equal(kind({ uiTier: true }), 'ui-tier')
  assert.equal(kind({ learnedIsolate: true }), 'learned-interference')
  assert.equal(kind({ moduleEnvProfile: 'KOVO_X=1' }), 'module-env-profile')
  assert.equal(kind({ moduleEnvProfile: null }), 'unreadable')
})

test('driver: hermetic per-file sandbox, isolated TAP parity, cpu delta, test-runner identity, exit traps, leak recycle', async t => {
  const dir = tempDir(t, 'warm-driver')
  const out = join(dir, 'facts.jsonl')
  const fixtures: Record<string, string> = {
    'probe-a.test.mjs': [
      "import { appendFileSync, existsSync, writeFileSync } from 'node:fs'",
      "import { tmpdir } from 'node:os'",
      "import { join } from 'node:path'",
      "test('probe', () => {",
      "  const seen = existsSync(join(tmpdir(), 'marker'))",
      "  writeFileSync(join(tmpdir(), 'marker'), '')",
      '  appendFileSync(process.env.KOVO_FT_OUT, JSON.stringify({ tmp: tmpdir(), data: process.env.KOVO_DATA_DIR,',
      "    seen, test: process.execArgv.includes('--test'), argv1: process.argv[1] }) + '\\n')",
      '  for (const c0 = process.cpuUsage(); process.cpuUsage(c0).user < 150_000; );',
      '})',
    ].join('\n'),
    'shapes.test.mjs': [
      "describe('suite', () => { it('i1', () => {}); it.skip('i2', () => {}); describe('inner', () => { it('i3', () => {}) }) })",
      "test('t', async t => { await t.test('s1', () => {}); await t.test('s2', { todo: true }, () => {}) })",
    ].join('\n'),
    'exit.test.mjs': "test('exits', () => { process.exit(0) })",
    'exitcode.test.mjs': "test('sets exitCode', () => { process.exitCode = 1 })",
    'leak.test.mjs':
      "import { createServer } from 'node:net'\ntest('leaves a server listening', () => { createServer().listen(0, '127.0.0.1') })",
  }
  for (const [name, body] of Object.entries(fixtures))
    writeFileSync(join(dir, name), `${HEADER}${body}\n`)
  writeFileSync(join(dir, 'probe-b.test.mjs'), readFileSync(join(dir, 'probe-a.test.mjs')))
  const pool = createWarmRunnerPool({
    heapRecycleBytes: Number.MAX_SAFE_INTEGER,
    bootTimeoutMs: 20_000,
    sandboxRoot: dir,
  })
  t.after(() => pool.close())
  const run = async (name: string) => {
    const r = await pool.run({
      file: join(dir, name),
      extraEnv: { KOVO_FT_OUT: out },
      timeoutMs: 10_000,
    })
    assert.equal(r.warm.kind, 'completed', JSON.stringify(r.warm))
    return r as { workerId: number; warm: Extract<WarmFileResult, { kind: 'completed' }> }
  }
  const a = await run('probe-a.test.mjs')
  const b = await run('probe-b.test.mjs')
  assert.equal(a.workerId, b.workerId, 'sequential files reuse the warm process')
  const facts = readFileSync(out, 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l))
  assert.deepEqual(
    facts.map(f => [f.seen, f.test]),
    [
      [false, true],
      [false, true],
    ],
    'fresh TMPDIR per file, --test identity',
  )
  assert.notEqual(facts[0].tmp, facts[1].tmp)
  assert.deepEqual(
    facts.map(f => f.argv1),
    [join(dir, 'probe-a.test.mjs'), join(dir, 'probe-b.test.mjs')],
  )
  for (const f of facts) {
    // One sandbox per file holds TMPDIR and KOVO_DATA_DIR (prepareHermeticTestDir may shorten its root onto /tmp).
    assert.equal(dirname(f.tmp), dirname(f.data), JSON.stringify(f))
    assert.equal(
      existsSync(dirname(f.tmp)),
      false,
      'the per-file sandbox is removed after the file',
    )
  }
  const cpuMs = a.warm.cpuMs
  assert.ok(cpuMs !== null && cpuMs >= 150 && cpuMs < 2_000, `cpuMs ${cpuMs}`)

  const shapes = await run('shapes.test.mjs')
  const isolated = await spawnIsolatedFastTest(join(dir, 'shapes.test.mjs'), 10_000)
  assert.equal(isolated.kind, 'completed')
  const warmTap = parseTapOutput(shapes.warm.tap)
  assert.deepEqual(
    warmTap.cases.map(c => [c.name, c.status]),
    [
      ['suite > i1', 'pass'],
      ['suite > i2', 'skipped'],
      ['suite > inner > i3', 'pass'],
      ['t > s1', 'pass'],
      ['t > s2', 'todo'],
    ],
  )
  assert.deepEqual(
    { ...warmTap.summary, suites: 0 },
    { ...isolated.counts, suites: 0 },
    'summary counts equal an isolated run',
  )

  const ops = async (name: string) => (await run(name)).warm.violations.map(v => v.operation)
  assert.deepEqual(await ops('exit.test.mjs'), ['process.exit'])
  assert.deepEqual(await ops('exitcode.test.mjs'), ['process.exitCode'])
  assert.equal(process.exitCode, undefined)
  const leak = await run('leak.test.mjs')
  assert.ok(leak.warm.leakedHandles.length > 0, 'the listening server is reported')
  assert.equal(
    pool.telemetry['fast_tests.worker_recycles'],
    1,
    'a leaked handle retires the process',
  )
  assert.notEqual((await run('shapes.test.mjs')).workerId, leak.workerId)
})

test('live slots: auto runs shrink to free cores (own in-flight counted once), explicit budgets stay fixed', async () => {
  let load = 0
  // No procfs: the 1-minute load average is the whole signal (non-Linux fallback).
  const probe: CpuProbe = {
    cores: () => 8,
    cpuTimes: () => null,
    load1: () => load,
    now: () => 0,
    reservedCores: () => 0,
  }
  const live = R.createLiveSlotSizer({ ceiling: 8, live: true, probe })
  assert.equal(live(0), 8)
  load = 6 // 6 of our own units in flight: still the whole node
  assert.equal(live(6), 8)
  load = 10 // 4 external + 6 ours
  assert.equal(live(6), 4)
  load = 40
  assert.equal(live(1), 2, 'never below the 2-slot floor')
  const busyHost: CpuProbe = {
    cores: () => 64,
    cpuTimes: () => null,
    load1: () => 99,
    now: () => 0,
    reservedCores: () => 0,
  }
  assert.equal(R.createLiveSlotSizer({ ceiling: 5, live: false, probe: busyHost })(3), 5)

  let peak = 0
  let inflight = 0
  const unit = (f: string): PoolUnit => ({ files: [f], expectedMs: 1, affected: false })
  const started: string[] = []
  const files = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts', 'tests/d.test.ts']
  const pool = (liveSlots: (n: number) => number, orderSeed: string | null) =>
    runUnitPool<PoolUnit, { file: string; ok: boolean }>({
      jobs: { ceiling: 3, liveSlots, orderSeed },
      limited: { test: () => false, max: 1 },
      source: {
        next: async () => (started.length || inflight ? null : { id: 0, units: files.map(unit) }),
        settled: () => {},
        close: () => {},
      },
      run: async u => {
        started.push(u.files[0])
        peak = Math.max(peak, (inflight += 1))
        await new Promise(res => setTimeout(res, 5))
        inflight -= 1
        return { results: [{ file: u.files[0], ok: true }], requeue: [] }
      },
      settle: null,
    })
  await pool(() => 1, null)
  assert.equal(peak, 1, 'a live budget of 1 holds the 3-worker ceiling to one unit at a time')
  assert.deepEqual(started, files, 'no seed: path tie-break')
  const seeded = async (seed: string) => {
    started.length = 0
    await pool(() => 3, seed)
    return [...started]
  }
  const s1 = await seeded('7')
  assert.deepEqual(await seeded('7'), s1, 'one seed, one order')
  const orders = new Set([s1, await seeded('8'), await seeded('9')].map(o => o.join()))
  assert.ok(orders.size > 1, 'seeds rotate the order of equal-priority units')
})

test('slot wait wakes on fs.watch when another runner releases (no poll)', async t => {
  const dir = tempDir(t, 'slot-watch')
  const never = () => new Promise<void>(() => {})
  const alive = () => true
  const a = R.createTestSlotPool({ dir, slots: 1, pid: 910_001, isAlive: alive, sleep: never })
  const b = R.createTestSlotPool({ dir, slots: 1, pid: 910_002, isAlive: alive, sleep: never })
  const held = await a.acquire()
  let got: SlotLease | null = null
  const waiting = b.acquire().then(l => (got = l))
  await new Promise(res => setTimeout(res, 30))
  assert.equal(got, null, 'the single slot is held by the other runner')
  const t0 = performance.now()
  held.release()
  await waiting
  // `sleep: never` leaves the slot dir watch as the only wake path; the latency is a perf-lane budget.
  checkPerfBudget({
    file: import.meta.filename,
    name: 'slot-watch-wake',
    ms: performance.now() - t0,
    budgetMs: 1_000,
  })
  assert.equal(b.stats().watchErrors, 0)
  got!.release()
})

test('real process: run-fast-tests routes warm, settles trap hits and red fallbacks isolated, KOVO_WARM_POOL=0 is the reference', t => {
  const repo = tempDir(t, 'rft-warm')
  const tests = join(repo, 'tests')
  mkdirSync(tests)
  const file = (name: string, body: string) =>
    writeFileSync(join(tests, name), `${HEADER}${body}\n`)
  file('pure-a.test.ts', "test('pure a', () => assert.ok(true))")
  file('pure-b.test.ts', "test('pure b', () => assert.ok(true))")
  file('warm-ok.test.ts', "after(() => {})\ntest('warm ok', () => assert.ok(true))")
  file(
    'warm-chdir.test.ts',
    "after(() => {})\ntest('chdir', () => { const c = process.cwd(); process.chdir('/'); process.chdir(c) })",
  )
  file(
    'warm-only-fail.test.ts',
    "after(() => {})\ntest('no ipc', () => assert.equal(typeof process.send, 'undefined'))",
  )
  const env = (extra: Record<string, string>) => {
    const e: NodeJS.ProcessEnv = {
      ...process.env,
      KOVO_FAST_TEST_TIMINGS: '0',
      KOVO_CACHE_DIR: join(repo, 'c'),
      ...extra,
    }
    for (const k of [
      'KOVO_FAST_TEST_JOBS',
      'KOVO_FAST_TEST_JOBS_AUTO',
      'KOVO_TEST_CONCURRENCY',
      'NODE_TEST_CONTEXT',
    ])
      delete e[k]
    return e
  }
  const run = (extra: Record<string, string>) =>
    spawnSync('bash', [RUN_FAST_TESTS, '--suites-only', '--tests-dir', tests], {
      cwd: ROOT,
      env: env(extra),
      encoding: 'utf8',
      timeout: 20_000,
    })
  const warm = run({})
  const log = `${warm.stdout}\n${warm.stderr}`
  assert.equal(warm.status, 0, log)
  assert.match(
    log,
    /Scheduling: 2 file\(s\) in 1 shared batch\(es\) \(size<=\d+\), 3 warm, 0 isolated/,
  )
  assert.match(log, /ISOLATION_REQUIRED \S*warm-chdir\.test\.ts: process\.chdir/)
  assert.match(
    log,
    /WARM_FALLBACK_RED \S*warm-only-fail\.test\.ts: warm failed \(case failures: no ipc/,
  )
  assert.match(log, /"fast_tests\.warm_fallbacks":1,"fast_tests\.isolation_required":1/)
  assert.match(log, /5\/5 files passed/)

  const reference = run({ KOVO_WARM_POOL: '0' })
  assert.equal(reference.status, 0, reference.stderr)
  assert.match(reference.stdout, /, 0 warm, 3 isolated/)
  assert.doesNotMatch(`${reference.stdout}${reference.stderr}`, /fast-test warm pool:/)

  file('warm-real-fail.test.ts', "after(() => {})\ntest('really fails', () => assert.equal(1, 2))")
  const red = run({})
  assert.equal(red.status, 1, 'a file that fails warm AND isolated stays a hard FAIL')
  assert.doesNotMatch(`${red.stdout}${red.stderr}`, /WARM_FALLBACK_RED \S*warm-real-fail/)
})
