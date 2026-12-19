/**
 * Weighted host test-slot pool (scripts/run-fast-tests.mjs, wired by scripts/run-fast-tests.sh):
 *
 *   1. `testSlotWeight` turns a file's isolated CPU/wall history (`GATE_FILE_CPU_MS` / `GATE_FILE_MS`) into the
 *      cores it holds, clamped to `1..4`;
 *   2. `createTestSlotPool().acquire(weight)` claims all-or-none (never over capacity), clamps `weight` to the
 *      capacity so a heavy child always fits an idle pool, serves in-process waiters FIFO (a heavy waiter is never
 *      starved by lighter ones behind it), and `release()` frees exactly the acquired weight, once, even after a
 *      throw (a failing mid-claim rolls back the slots already taken); across runner processes the waiter that found
 *      the pool short holds the host-wide `head` claim, and other runners defer to it (cross-process FIFO);
 *   3. the real runner persists per-file CPU ms beside wall ms and acquires its children with that weight.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'

const REPO_ROOT = join(import.meta.dirname, '..')

interface SlotLease {
  index: number
  indices: number[]
  weight: number
  release: () => number
}
interface SlotStats {
  acquisitions: number
  waited: number
  heavy: number
  maxWeight: number
}
interface SlotPool {
  acquire: (weight?: number) => Promise<SlotLease>
  releaseAll: () => void
  stats: () => SlotStats
}
/** Typed view of the untyped ESM helpers. */
const { createTestSlotPool, testSlotWeight, TEST_SLOT_HEAVY_CORES } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'run-fast-tests.mjs')).href
)) as {
  createTestSlotPool: (opts: {
    dir: string
    slots: number
    pid?: number
    isAlive?: (pid: number) => boolean
  }) => SlotPool
  testSlotWeight: (history: { cpuMs?: number; wallMs?: number }) => number
  TEST_SLOT_HEAVY_CORES: number
}

function tempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

describe('testSlotWeight: CPU/wall history -> cores', { concurrency: true }, () => {
  test('rounds the CPU-to-wall ratio and clamps it to 1..4', () => {
    assert.equal(TEST_SLOT_HEAVY_CORES, 4)
    assert.equal(testSlotWeight({ cpuMs: 2300, wallMs: 1000 }), 2, 'a 2.3-core test holds 2 slots')
    assert.equal(testSlotWeight({ cpuMs: 2600, wallMs: 1000 }), 3)
    assert.equal(testSlotWeight({ cpuMs: 900, wallMs: 1000 }), 1)
    assert.equal(
      testSlotWeight({ cpuMs: 100, wallMs: 1000 }),
      1,
      'an idle-waiting test still holds 1',
    )
    assert.equal(testSlotWeight({ cpuMs: 9000, wallMs: 1000 }), 4, 'never above 4')
  })

  test('missing or unusable history is weight 1', () => {
    assert.equal(testSlotWeight({}), 1)
    assert.equal(testSlotWeight({ wallMs: 1000 }), 1)
    assert.equal(testSlotWeight({ cpuMs: 3000 }), 1)
    assert.equal(testSlotWeight({ cpuMs: 3000, wallMs: 0 }), 1)
    assert.equal(testSlotWeight({ cpuMs: Number.NaN, wallMs: 1000 }), 1)
    assert.equal(testSlotWeight({ cpuMs: 0, wallMs: 1000 }), 1)
  })
})

describe('weighted all-or-none acquire', { concurrency: true }, () => {
  test('mixed weights never over-subscribe capacity and leave no slot files behind', async t => {
    const dir = join(tempDir(t, 'wslots-cap-'), 'test-slots')
    const pool = createTestSlotPool({ dir, slots: 4 })
    const weights = [3, 1, 2, 4, 1, 1, 2, 3, 1, 2]
    let active = 0
    let peak = 0
    await Promise.all(
      weights.map(async w => {
        const lease = await pool.acquire(w)
        assert.equal(lease.weight, w)
        assert.equal(new Set(lease.indices).size, w)
        active += w
        peak = Math.max(peak, active)
        assert.ok(active <= 4, `held weight ${active} exceeds the 4-slot capacity`)
        await delay(15)
        active -= w
        assert.equal(lease.release(), w)
      }),
    )
    assert.equal(peak, 4)
    assert.equal(pool.stats().acquisitions, weights.length)
    assert.equal(pool.stats().maxWeight, 4)
    assert.equal(pool.stats().heavy, 6)
    assert.deepEqual(readdirSync(dir), [])
  })

  test('weight above capacity is clamped: an idle pool runs it at once, a busy pool after release', async t => {
    const dir = join(tempDir(t, 'wslots-clamp-'), 'test-slots')
    const pool = createTestSlotPool({ dir, slots: 3 })
    const solo = await pool.acquire(10)
    assert.equal(solo.weight, 3)
    assert.deepEqual([...solo.indices].sort(), [0, 1, 2])
    assert.equal(solo.release(), 3)

    const light = await pool.acquire(1)
    let heavyIn = false
    const heavy = pool.acquire(3).then(lease => ((heavyIn = true), lease))
    await delay(60)
    assert.equal(heavyIn, false, 'all-or-none: 2 free slots never satisfy weight 3')
    assert.deepEqual(
      readdirSync(dir).filter(n => n.startsWith('slot-')),
      [`slot-${light.index}`],
      'the waiting heavy acquire holds no partial claim',
    )
    light.release()
    const lease = await heavy
    assert.equal(lease.weight, 3)
    assert.equal(lease.release(), 3)
    assert.deepEqual(readdirSync(dir), [])
  })

  test('a heavy waiter is served before lighter acquisitions queued behind it (FIFO)', async t => {
    const dir = join(tempDir(t, 'wslots-fifo-'), 'test-slots')
    const pool = createTestSlotPool({ dir, slots: 4 })
    const lights = await Promise.all([pool.acquire(), pool.acquire(), pool.acquire()])
    const order: string[] = []
    const heavy = pool.acquire(4).then(lease => (order.push('heavy'), lease))
    const late = pool.acquire(1).then(lease => (order.push('late'), lease))
    await delay(60)
    assert.deepEqual(
      order,
      [],
      'the free slot is reserved for the queued heavy head, not the later light one',
    )
    for (const l of lights) l.release()
    const h = await heavy
    await delay(40)
    assert.deepEqual(
      order,
      ['heavy'],
      'the light one still waits while the heavy child holds every slot',
    )
    h.release()
    ;(await late).release()
    assert.deepEqual(order, ['heavy', 'late'])
    assert.equal(pool.stats().waited, 2)
    assert.deepEqual(readdirSync(dir), [])
  })
})

describe('cross-process head-of-line fairness', () => {
  test("a heavy waiter in one runner is not starved by another runner's light acquisitions", async t => {
    const dir = join(tempDir(t, 'wslots-xproc-'), 'test-slots')
    const alive = () => true
    const lightRunner = createTestSlotPool({ dir, slots: 2, pid: 900_001, isAlive: alive })
    const heavyRunner = createTestSlotPool({ dir, slots: 2, pid: 900_002, isAlive: alive })
    const first = await lightRunner.acquire(1)
    const order: string[] = []
    const heavy = heavyRunner.acquire(2).then(lease => (order.push('heavy'), lease))
    await delay(30)
    assert.ok(readdirSync(dir).includes('head'), 'the short heavy waiter holds the host-wide head')
    const late = lightRunner.acquire(1).then(lease => (order.push('late'), lease))
    await delay(60)
    assert.deepEqual(
      order,
      [],
      "the free slot is left for the other runner's head, not taken by a light child",
    )
    first.release()
    const h = await heavy
    assert.equal(h.weight, 2)
    assert.deepEqual(order, ['heavy'])
    h.release()
    ;(await late).release()
    assert.deepEqual(order, ['heavy', 'late'])
    assert.deepEqual(readdirSync(dir), [], 'no slot or head claim left behind')
  })

  test('a dead head is ignored: its runner crashed, so the free slot is taken at once', async t => {
    const dir = join(tempDir(t, 'wslots-deadhead-'), 'test-slots')
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, 'head'), '900003\n')
    const pool = createTestSlotPool({ dir, slots: 2, pid: 900_004, isAlive: p => p !== 900_003 })
    const lease = await pool.acquire(1)
    assert.equal(pool.stats().waited, 0)
    lease.release()
  })
})

describe('release returns the exact acquired weight', { concurrency: true }, () => {
  test('release frees exactly its own slots once, also when the guarded body throws', async t => {
    const dir = join(tempDir(t, 'wslots-release-'), 'test-slots')
    const pool = createTestSlotPool({ dir, slots: 4 })
    const other = await pool.acquire(1)
    let lease: SlotLease | null = null
    await assert.rejects(async () => {
      lease = await pool.acquire(3)
      try {
        throw new Error('test child crashed')
      } finally {
        assert.equal(lease.release(), 3)
      }
    }, /test child crashed/)
    assert.equal((lease as SlotLease | null)?.release(), 0, 'a second release frees nothing')
    assert.deepEqual(
      readdirSync(dir),
      [`slot-${other.index}`],
      "the other lease's slot is untouched",
    )
    const full = pool.acquire(3)
    assert.equal((await full).weight, 3, 'the released weight is immediately reusable')
    pool.releaseAll()
    assert.deepEqual(readdirSync(dir), [])
  })

  test('a claim that throws mid-acquire rolls back the slots it already took', async t => {
    const dir = join(tempDir(t, 'wslots-throw-'), 'test-slots')
    mkdirSync(join(dir, 'slot-1'), { recursive: true }) // reading this "claim" throws EISDIR
    const pool = createTestSlotPool({ dir, slots: 3 })
    await assert.rejects(pool.acquire(3), /EISDIR/)
    assert.deepEqual(readdirSync(dir), ['slot-1'], 'slots 0 and 2 were released, not leaked')
    rmSync(join(dir, 'slot-1'), { recursive: true })
    const lease = await pool.acquire(3)
    assert.equal(lease.release(), 3, 'the failed acquisition left no stuck queue head behind')
  })
})

// Real runner: CPU history persisted beside wall history drives the weight its children are acquired with.
test('run-fast-tests.sh persists CPU history and acquires children with the weighted slot count', t => {
  const root = tempDir(t, 'wslots-e2e-')
  const shadow = join(root, 'shadow')
  const testsDir = join(shadow, 'tests')
  mkdirSync(testsDir, { recursive: true })
  symlinkSync(join(REPO_ROOT, 'scripts'), join(shadow, 'scripts'), 'dir')
  symlinkSync(join(REPO_ROOT, 'node_modules'), join(shadow, 'node_modules'), 'dir')
  const pass = "import { test } from 'node:test'\ntest('t', () => {})\n"
  writeFileSync(join(testsDir, 'heavy.test.ts'), pass)
  writeFileSync(join(testsDir, 'light.test.ts'), pass)
  const timingsPath = join(root, 'fast-test-timings.json')
  // heavy: 4 cores of history (clamped to the 2-slot capacity); light: under 1 core.
  const history = {
    version: 1,
    files: { 'tests/heavy.test.ts': 1000, 'tests/light.test.ts': 1000, 'tests/gone.test.ts': 5 },
    cpuMs: { 'tests/heavy.test.ts': 4000, 'tests/light.test.ts': 300, 'tests/gone.test.ts': 5 },
  }
  writeFileSync(timingsPath, JSON.stringify(history))
  const qPath = join(root, 'QUARANTINE.json')
  writeFileSync(qPath, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_FAST_TEST_BATCH_SIZE: '0',
    KOVO_FAST_TEST_TIMINGS: timingsPath,
    KOVO_AFFECTED_FIRST: '0',
    KOVO_NO_FLAKE_RETRY: '1',
    KOVO_POOL_OFF: '1',
    KOVO_STATE_DIR: join(root, 'runner-state'),
    KOVO_CACHE_DIR: join(root, 'runner-cache'),
    KOVO_TEST_SLOTS: '2',
  }
  delete env.NODE_TEST_CONTEXT
  const gate = spawnSync(
    'bash',
    [
      join(shadow, 'scripts/run-fast-tests.sh'),
      '--suites-only',
      '--json',
      '--jobs',
      '2',
      '--file',
      'tests/heavy.test.ts',
      '--file',
      'tests/light.test.ts',
      '--quarantine',
      qPath,
      '--skip-git-cap-check',
    ],
    { cwd: shadow, env, encoding: 'utf8', timeout: 60_000 },
  )
  assert.equal(gate.status, 0, `${gate.stdout}\n${gate.stderr}`)
  const report = JSON.parse(gate.stdout.slice(gate.stdout.indexOf('{'))) as {
    batching: { testSlots: SlotStats & { slots: number } }
  }
  const slots = report.batching.testSlots
  assert.equal(slots.slots, 2)
  assert.equal(slots.acquisitions, 2)
  assert.equal(slots.heavy, 1, 'only the 4-core-history file was acquired weighted')
  assert.equal(slots.maxWeight, 2, 'weight 4 clamped to the 2-slot capacity')
  assert.deepEqual(readdirSync(join(root, 'runner-cache', 'test-slots')), [])

  const saved = JSON.parse(readFileSync(timingsPath, 'utf8')) as {
    files: Record<string, number>
    cpuMs: Record<string, number>
  }
  assert.deepEqual(Object.keys(saved.files), ['tests/heavy.test.ts', 'tests/light.test.ts'])
  assert.deepEqual(Object.keys(saved.cpuMs), ['tests/heavy.test.ts', 'tests/light.test.ts'])
  assert.notEqual(
    saved.cpuMs['tests/heavy.test.ts'],
    4000,
    'CPU history refreshed from the measured run',
  )
  for (const ms of Object.values(saved.cpuMs)) assert.ok(Number.isFinite(ms) && ms > 0)
})
