/**
 * Fast-test runner CPU hygiene (FLEET-CPU-OPTIMIZE b2 + c2), real processes only:
 *   1. `scripts/lib/fast-test-spawn.mts`: a timed-out child is killed as a whole process group (`SIGTERM`, then
 *      `SIGKILL` after the grace), so SIGTERM-ignoring children AND grandchildren die; a child that exits while a
 *      backgrounded grandchild still holds its stdout pipe resolves promptly with the grandchild reaped.
 *   2. `createTestSlotPool` (scripts/run-fast-tests.mjs): the host-wide slot pool caps concurrent acquisitions,
 *      blocks across processes, and reclaims the slots of a SIGKILLed holder.
 *   3. `planBatchSalvage`: a rejected batch keeps TAP-verified completed passing files (real truncated TAP from a
 *      timed-out `--test-isolation=none` child; a full-stream case failure), never an unattributable exit.
 *   4. `scripts/run-fast-tests.sh` end to end: a batch rejected by one failing file re-runs ONLY that file.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnTestChild } from '../scripts/lib/fast-test-spawn.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

interface SlotLease {
  index: number
  release: () => void
}
interface SlotPool {
  acquire: () => Promise<SlotLease>
  releaseAll: () => void
  stats: () => { acquisitions: number; waited: number; slots: number }
}
type SplitTap = (tapText: string, events: Array<{ file: string }>) => Map<string, string> | null
interface SalvagePlan {
  mode: 'none' | 'partial' | 'complete'
  why: string
  segments: Map<string, string>
}
/** Typed view of the untyped ESM helpers. */
const { createTestSlotPool, hostTestSlotCount, planBatchSalvage } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'run-fast-tests.mjs')).href
)) as {
  createTestSlotPool: (opts: { dir: string; slots: number }) => SlotPool
  hostTestSlotCount: (opts: { nproc?: number; envSlots?: string }) => number
  planBatchSalvage: (opts: {
    files: string[]
    reason: string
    culprits?: string[]
    events: Array<{ file: string; ok: boolean; durationMs: number }> | null
    tapText: string
    splitTap: SplitTap
  }) => SalvagePlan
}
const BATCHES_PATH = join(REPO_ROOT, 'scripts', 'lib', 'fast-test-batches.mjs')
const { parseBatchEventsJsonl, splitBatchTapByFile } = (await import(
  pathToFileURL(BATCHES_PATH).href
)) as {
  parseBatchEventsJsonl: (
    text: string,
  ) => Array<{ file: string; ok: boolean; durationMs: number }> | null
  splitBatchTapByFile: SplitTap
}

function tempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Live and not a zombie (a reparented, killed grandchild may linger as `Z` until its reaper waits). */
function alive(pid: number): boolean {
  try {
    return readFileSync(`/proc/${pid}/stat`, 'utf8').split(') ')[1]?.[0] !== 'Z'
  } catch {
    return false // no /proc entry: the process is gone
  }
}

async function waitDead(pids: number[], ms = 2000): Promise<number[]> {
  const deadline = Date.now() + ms
  while (pids.some(alive) && Date.now() < deadline) await delay(20)
  return pids.filter(alive)
}

const readPid = (file: string) => Number(readFileSync(file, 'utf8').trim())

describe('fast-test-spawn: process-group kill', { concurrency: true }, () => {
  test('timeout SIGKILLs a SIGTERM-ignoring child and its SIGTERM-ignoring grandchild', async t => {
    const dir = tempDir(t, 'ftpg-timeout-')
    const [self, gc] = [join(dir, 'self.pid'), join(dir, 'gc.pid')]
    const script =
      `trap '' TERM; echo $$ > "${self}"; (trap '' TERM; while :; do sleep 0.05; done) & ` +
      `echo $! > "${gc}"; while :; do sleep 0.05; done`
    const res = await spawnTestChild('bash', ['-c', script], {
      env: { PATH: process.env.PATH },
      timeoutMs: 400,
      killGraceMs: 300,
      maxOutputBytes: 1024,
      idle: null,
    })
    assert.equal(res.err?.killed, true, 'a wall-clock kill is reported as killed')
    assert.equal(res.err?.signal, 'SIGKILL', 'SIGTERM was ignored, so the group needed SIGKILL')
    assert.deepEqual(
      await waitDead([readPid(self), readPid(gc)]),
      [],
      'child and grandchild are gone',
    )
  })

  test('normal exit reaps a lingering grandchild that still holds the stdout pipe', async t => {
    const dir = tempDir(t, 'ftpg-linger-')
    const gc = join(dir, 'gc.pid')
    const script = `echo hello; (trap '' TERM; sleep 30) & echo $! > "${gc}"; exit 0`
    const t0 = Date.now()
    const res = await spawnTestChild('bash', ['-c', script], {
      env: { PATH: process.env.PATH },
      timeoutMs: 20_000,
      killGraceMs: 300,
      maxOutputBytes: 1024,
      idle: null,
    })
    assert.equal(res.err, null)
    assert.equal(res.stdout.trim(), 'hello')
    checkPerfBudget({
      file: import.meta.filename,
      name: 'reap-lingering-grandchild',
      ms: Date.now() - t0,
      budgetMs: 5000,
    })
    assert.deepEqual(await waitDead([readPid(gc)]), [])
  })

  test('non-zero exit and spawn failure keep execFile-shaped errors', async () => {
    const opts = {
      env: { PATH: process.env.PATH },
      timeoutMs: 5000,
      maxOutputBytes: 1024,
      idle: null,
    }
    const failed = await spawnTestChild('bash', ['-c', 'echo boom >&2; exit 3'], opts)
    assert.equal(failed.err?.code, 3)
    assert.equal(failed.err?.killed, false)
    assert.equal(failed.stderr.trim(), 'boom')
    const missing = await spawnTestChild(join(REPO_ROOT, 'no-such-binary-ftpg'), [], opts)
    assert.equal(missing.err?.code, 'ENOENT')
  })
})

describe('host-wide test slot pool', { concurrency: true }, () => {
  test('default ceiling is 80% of cores (min 1); KOVO_TEST_SLOTS overrides', () => {
    assert.equal(hostTestSlotCount({ nproc: 32 }), 25)
    assert.equal(hostTestSlotCount({ nproc: 1 }), 1)
    assert.equal(hostTestSlotCount({ nproc: 32, envSlots: '3' }), 3)
    assert.equal(hostTestSlotCount({ nproc: 10, envSlots: 'x' }), 8)
  })

  test('caps concurrent acquisitions and leaves no slot files behind', async t => {
    const dir = join(tempDir(t, 'ftpg-slots-'), 'test-slots')
    const pool = createTestSlotPool({ dir, slots: 2 })
    let active = 0
    let peak = 0
    await Promise.all(
      Array.from({ length: 6 }, async () => {
        const lease = await pool.acquire()
        active += 1
        peak = Math.max(peak, active)
        await delay(30)
        active -= 1
        lease.release()
      }),
    )
    assert.equal(peak, 2)
    assert.equal(pool.stats().acquisitions, 6)
    assert.ok(pool.stats().waited >= 4, 'four acquisitions had to wait for a slot')
    assert.deepEqual(readdirSync(dir), [])
  })

  test('blocks on slots held by another process and reclaims them once it is SIGKILLed', async t => {
    const dir = join(tempDir(t, 'ftpg-xproc-'), 'test-slots')
    const holderSrc =
      `const m = await import(${JSON.stringify(pathToFileURL(join(REPO_ROOT, 'scripts', 'run-fast-tests.mjs')).href)});` +
      `const p = m.createTestSlotPool({ dir: ${JSON.stringify(dir)}, slots: 2 });` +
      `await p.acquire(); await p.acquire(); process.stdout.write('held\\n'); setInterval(() => {}, 1000)`
    const { child, killGroup } = spawnDisposable(
      t,
      process.execPath,
      ['--input-type=module', '-e', holderSrc],
      {
        stdio: ['ignore', 'pipe', 'inherit'],
      },
    )
    await new Promise<void>((res, rej) => {
      child.stdout?.on('data', (d: Buffer) => d.toString().includes('held') && res())
      child.on('exit', code => rej(new Error(`holder exited early (${code})`)))
    })
    const pool = createTestSlotPool({ dir, slots: 2 })
    let acquired = false
    const pending = pool.acquire().then(lease => {
      acquired = true
      return lease
    })
    await delay(150)
    assert.equal(acquired, false, 'both host slots are held by the other process')
    await killGroup('SIGKILL')
    const lease = await pending
    assert.ok(lease.index === 0 || lease.index === 1)
    pool.releaseAll()
  })
})

describe('rejected-batch salvage', { concurrency: true }, () => {
  test('timeout: real truncated TAP keeps only files followed by another file, re-runs the rest', async t => {
    const dir = tempDir(t, 'ftpg-salvage-')
    const pass = (name: string) => `import { test } from 'node:test'\ntest('${name}', () => {})\n`
    writeFileSync(join(dir, 'a.test.mjs'), pass('a1') + "test('a2', () => {})\n")
    writeFileSync(join(dir, 'b.test.mjs'), pass('b1'))
    // Sync-blocks after the earlier results flush: SIGTERM cannot run JS, so the stream is cut by SIGKILL.
    writeFileSync(
      join(dir, 'c.test.mjs'),
      "import { test } from 'node:test'\ntest('c hangs', async () => {\n" +
        '  await new Promise(r => setTimeout(r, 300))\n' +
        '  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0)\n})\n',
    )
    const [tapPath, eventsPath] = [join(dir, 'r.tap'), join(dir, 'r.jsonl')]
    const files = ['a.test.mjs', 'b.test.mjs', 'c.test.mjs'].map(f => join(dir, f))
    const res = await spawnTestChild(
      process.execPath,
      [
        '--test',
        '--test-isolation=none',
        '--test-reporter=tap',
        `--test-reporter-destination=${tapPath}`,
        `--test-reporter=${BATCHES_PATH}`,
        `--test-reporter-destination=${eventsPath}`,
        ...files,
      ],
      {
        env: { PATH: process.env.PATH },
        timeoutMs: 1800,
        killGraceMs: 200,
        maxOutputBytes: 1 << 20,
        idle: null,
      },
    )
    assert.equal(res.err?.killed, true)
    const events = parseBatchEventsJsonl(readFileSync(eventsPath, 'utf8'))
    const plan = planBatchSalvage({
      files,
      reason: 'timeout',
      events,
      tapText: readFileSync(tapPath, 'utf8'),
      splitTap: splitBatchTapByFile,
    })
    assert.equal(plan.mode, 'partial')
    // b reported last: it may still have had unreported tests, so only a is complete.
    assert.deepEqual([...plan.segments.keys()], [files[0]])
    assert.match(plan.segments.get(files[0]) ?? '', /^ok 2 - a2$/m)
  })

  const TAP = (results: Array<[boolean, string]>) =>
    `TAP version 13\n${results.map(([ok, n], i) => `${ok ? 'ok' : 'not ok'} ${i + 1} - ${n}`).join('\n')}\n1..${results.length}\n`
  const ev = (file: string, ok = true) => ({ file, ok, durationMs: 1 })

  test('exit 1 with an attributed failing file keeps every other file of the complete stream', () => {
    const plan = planBatchSalvage({
      files: ['a', 'b', 'c'],
      reason: 'exit 1',
      culprits: ['b'],
      events: [ev('a'), ev('b', false), ev('c')],
      tapText: TAP([
        [true, 'a'],
        [false, 'b'],
        [true, 'c'],
      ]),
      splitTap: splitBatchTapByFile,
    })
    assert.equal(plan.mode, 'complete')
    assert.deepEqual(
      [...plan.segments.keys()],
      ['a', 'b', 'c'],
      'caller evaluates b and re-runs it',
    )
  })

  test('unattributable exits and mismatched streams salvage nothing', () => {
    const base = {
      files: ['a', 'b'],
      events: [ev('a'), ev('b')],
      tapText: TAP([
        [true, 'a'],
        [true, 'b'],
      ]),
      splitTap: splitBatchTapByFile,
    }
    assert.equal(
      planBatchSalvage({ ...base, reason: 'exit 1', culprits: [] }).why,
      'unattributable_exit',
    )
    assert.equal(planBatchSalvage({ ...base, reason: 'exit 137', culprits: ['a'] }).mode, 'none')
    assert.equal(planBatchSalvage({ ...base, reason: 'attribution-mismatch' }).mode, 'none')
    // A root `after` hook failure adds a depth-0 result beyond the plan: the split rejects it.
    const hook = `${TAP([
      [true, 'a'],
      [true, 'b'],
    ]).replace(/1\.\.2\n$/, '')}not ok 3 - a\n1..2\n`
    const plan = planBatchSalvage({
      ...base,
      reason: 'exit 1',
      culprits: ['a'],
      events: [...base.events, ev('a', false)],
      tapText: hook,
    })
    assert.equal(plan.mode, 'none')
    assert.equal(planBatchSalvage({ ...base, reason: 'timeout', events: null }).why, 'unattributed')
  })
})

test('run-fast-tests.sh: a batch rejected by one failing file re-runs only that file', t => {
  const dir = tempDir(t, 'ftpg-e2e-')
  const root = join(dir, 'shadow-root')
  const testsDir = join(root, 'tests')
  const runs = join(dir, 'runs')
  mkdirSync(testsDir, { recursive: true })
  mkdirSync(runs)
  symlinkSync(join(REPO_ROOT, 'scripts'), join(root, 'scripts'), 'dir')
  symlinkSync(join(REPO_ROOT, 'node_modules'), join(root, 'node_modules'), 'dir')
  const fixture = (name: string, ok: boolean) =>
    [
      "import assert from 'node:assert/strict'",
      "import { appendFileSync } from 'node:fs'",
      "import { test } from 'node:test'",
      `test('${name}', () => {`,
      `  appendFileSync(${JSON.stringify(join(runs, name))}, 'x')`,
      `  assert.equal(${ok ? 1 : 2}, 1)`,
      '})',
    ].join('\n') + '\n'
  const names = ['ok-a', 'bad-b', 'ok-c']
  for (const n of names)
    writeFileSync(join(testsDir, `${n}.test.ts`), fixture(n, !n.startsWith('bad')))
  const seed = join(dir, 'seed.json')
  writeFileSync(
    seed,
    JSON.stringify({
      version: 1,
      files: Object.fromEntries(names.map(n => [`tests/${n}.test.ts`, 100])),
    }),
  )
  const qPath = join(dir, 'QUARANTINE.json')
  writeFileSync(qPath, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
  const cacheDir = join(dir, 'cache')
  const res = spawnSync(
    'bash',
    [
      join(root, 'scripts/run-fast-tests.sh'),
      '--suites-only',
      '--json',
      '--jobs',
      '2',
      '--tests-dir',
      testsDir,
      '--quarantine',
      qPath,
    ],
    {
      cwd: root,
      env: {
        ...process.env,
        KOVO_FAST_TEST_TIMINGS: '0',
        KOVO_AFFECTED_FIRST: '0',
        KOVO_NO_FLAKE_RETRY: '1',
        KOVO_FAST_TEST_BATCH_SEED: seed,
        KOVO_FAST_TEST_BATCH_SIZE: '8',
        KOVO_STATE_DIR: join(dir, 'state'),
        KOVO_CACHE_DIR: cacheDir,
        KOVO_TEST_SLOTS: '2',
      },
      encoding: 'utf8',
      timeout: 90_000,
    },
  )
  assert.notEqual(res.status, 0, 'bad-b fails for real')
  const r = JSON.parse(res.stdout) as {
    batching: {
      batches: number
      fallbacks: Array<{ reason: string; culprits: string[]; salvaged: string[] }>
      testSlots: { acquisitions: number; slots: number }
    }
    files: Array<{ file: string; mode: string; ok: boolean }>
  }
  assert.equal(r.batching.batches, 1)
  assert.equal(r.batching.fallbacks.length, 1, res.stderr)
  const [fb] = r.batching.fallbacks
  assert.equal(fb.reason, 'exit 1')
  assert.deepEqual(fb.culprits, ['tests/bad-b.test.ts'])
  assert.deepEqual([...fb.salvaged].sort(), ['tests/ok-a.test.ts', 'tests/ok-c.test.ts'])
  const modes = Object.fromEntries(r.files.map(f => [f.file, `${f.mode}:${f.ok}`]))
  assert.deepEqual(modes, {
    'tests/ok-a.test.ts': 'batch:true',
    'tests/bad-b.test.ts': 'batch-fallback:false',
    'tests/ok-c.test.ts': 'batch:true',
  })
  const count = (n: string) => readFileSync(join(runs, n), 'utf8').length
  assert.deepEqual(names.map(count), [1, 2, 1], 'only the failing file re-ran')
  // Every child ran under a host slot from KOVO_CACHE_DIR, and every slot was released.
  assert.equal(r.batching.testSlots.slots, 2)
  assert.equal(r.batching.testSlots.acquisitions, 2, 'one batch child + one isolated re-run')
  assert.ok(existsSync(join(cacheDir, 'test-slots')))
  assert.deepEqual(readdirSync(join(cacheDir, 'test-slots')), [])
})
