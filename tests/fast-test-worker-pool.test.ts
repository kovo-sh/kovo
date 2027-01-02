/**
 * Warm forked fast-test executor (`scripts/lib/fast-test-worker-pool.mts` + `fast-test-runner-driver.mts`), the ONE
 * default executor of `scripts/run-fast-tests.sh`. Real processes only: real forked driver processes over temp
 * fixture files, and the real runner script end to end over a `--tests-dir` fixture suite.
 *
 *  1. Per file: a fresh hermetic sandbox (`KOVO_DATA_DIR` / `TMPDIR`, removed after the file) and the driver's own env
 *     restored before the next file; an env leak or `process.chdir` trips the isolation trap; case failures are
 *     attributed in the file's TAP; late async errors are file-level errors; CPU time is the file's own delta.
 *  2. Timeouts: a hung file loses only its own process; the next file starts on a fresh one.
 *  3. Affinity: env-profile files see their profile preset, repo guards get their preload, and a fresh process of
 *     another affinity retires the oldest idle one (live processes never exceed the concurrent runs).
 *  4. Admission: `warmSourceFacts` + `warmEligibility` pick warm vs isolated and the env-profile / repo-guard affinity.
 *  5. Runner e2e: warm by default, trap hits re-run isolated (authoritative), a warm-only failure is a
 *     WARM_FALLBACK_RED isolated re-run, never a silent green.
 *  6. Base re-run parity: under the gate's long `TMPDIR`, a gate-isolated file and a scoped (`--files`) file get the
 *     same short sandbox. The fleet orphan reaper covers older branches' `/tmp/kf-*` (processes and leftover dirs);
 *     run dirs are covered in `test-sandbox-lifetime.test.ts`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  createWarmRunnerPool,
  FAST_TEST_WORKER_HEAP_RECYCLE_BYTES,
  spawnIsolatedFastTest,
  type WarmAdmissionFacts,
  type WarmAffinity,
  type WarmFileResult,
  warmEligibility,
  warmVerdict,
} from '../scripts/lib/fast-test-worker-pool.mts'
import { reapLocalOrphans } from '../scripts/lib/pool-orphan-reaper.mts'
import { parseWatchesFolderHeader } from '../scripts/lib/test-file-header.mts'
import {
  buildHermeticNodeTestArgs,
  buildHermeticTestEnv,
  parseTapOutput,
  tracerImports,
} from '../scripts/runtime-profile.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
type UnitClass = { kind: 'warm' } | { kind: 'isolated'; reason: string }
interface SchedulingModule {
  planFastTestUnits(input: {
    files: string[]
    classOf: (file: string) => UnitClass
    expectedMs: (file: string) => number
    affected: string[]
  }): Array<UnitClass & { files: string[]; expectedMs: number; affected: boolean }>
  warmSourceFacts(input: {
    file: string
    source: string | null
    repoGuardMember: boolean
  }): Pick<WarmAdmissionFacts, 'file' | 'isolatedHeader' | 'isolatePath' | 'env' | 'repoGuard'>
  parseIsolatedHeader(source: string): { reason: string } | null
}
const S = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/fast-test-batches.mjs')).href
)) as SchedulingModule
// Built by concatenation so this file's own source stays free of the static mutation patterns it exercises.
const PENV = ['process', 'env'].join('.')
const PCHDIR = ['process', 'chdir'].join('.')
const HDR = ['@', 'isolated'].join('')
const GUARD_FLAG = ['globalThis', '__kovoGuardPreload'].join('.')
const HEAD = "import assert from 'node:assert/strict'\nimport { test } from 'node:test'\n"

function makeTempDir(t: Pick<TestContext, 'after'>, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

type Completed = Extract<WarmFileResult, { kind: 'completed' }>
function completed(warm: WarmFileResult): Completed {
  assert.equal(warm.kind, 'completed', JSON.stringify(warm))
  return warm as Completed
}

describe('fast-test warm executor', { concurrency: true }, () => {
  test('per-file sandbox, env restore, trap, TAP attribution, file errors, timeout, and affinity on real processes', async t => {
    const dir = makeTempDir(t, 'kovo-ftp-')
    const log = join(dir, 'probe.jsonl')
    const fixture = (name: string, body: string): string => {
      const file = join(dir, name)
      writeFileSync(file, body)
      return file
    }
    const probe = fixture(
      'probe.test.mjs',
      `${HEAD}import { appendFileSync, existsSync, writeFileSync } from 'node:fs'\nimport { join } from 'node:path'\n` +
        `test('probe', () => {\n` +
        `  const data = ${PENV}.KOVO_DATA_DIR\n` +
        `  assert.equal(existsSync(join(data, 'marker')), false, 'a fresh data dir per file')\n` +
        `  writeFileSync(join(data, 'marker'), 'x')\n` +
        `  appendFileSync(${JSON.stringify(log)}, JSON.stringify({ pid: process.pid, data, tmp: ${PENV}.TMPDIR, ` +
        `lab: ${PENV}.KOVO_ALLOW_LOCAL_LAB ?? null, leaky: ${PENV}.KOVO_LEAKY ?? null, ` +
        `guard: ${GUARD_FLAG} === true }) + '\\n')\n})\n`,
    )
    const leak = fixture(
      'leak.test.mjs',
      `${HEAD}test('leaks', () => { ${PENV}.KOVO_LEAKY = '1' })\n`,
    )
    const chdir = fixture('chdir.test.mjs', `${HEAD}test('moves', () => { ${PCHDIR}('/') })\n`)
    const failing = fixture(
      'fail.test.mjs',
      `${HEAD}test('green case', () => {})\ntest('red case', () => { assert.equal(1, 2) })\n` +
        // node:test precedence: a failing `todo` and a `skip` never count as failures.
        `test('open todo', { todo: 'tracked' }, () => { assert.equal(1, 2) })\ntest('later', { skip: true }, () => {})\n`,
    )
    const late = fixture(
      'late.test.mjs',
      `${HEAD}test('passes', () => { setTimeout(() => { throw new Error('late boom') }, 100) })\n`,
    )
    const hang = fixture('hang.test.mjs', `${HEAD}test('spins', () => { while (true) {} })\n`)
    const preload = fixture('guard-preload.mjs', `${GUARD_FLAG} = true\n`)

    const sandboxRoot = join(dir, 'sandboxes')
    mkdirSync(sandboxRoot)
    const pool = createWarmRunnerPool({
      heapRecycleBytes: FAST_TEST_WORKER_HEAP_RECYCLE_BYTES,
      sandboxRoot,
      repoGuardImports: [pathToFileURL(preload).href],
    })
    t.after(() => pool.close())
    const plain: WarmAffinity = { kind: 'plain' }
    const run = (file: string, affinity: WarmAffinity = plain, timeoutMs = 60_000) =>
      pool.run({
        file,
        extraEnv: {},
        limits: { stuckMs: timeoutMs, wallMs: timeoutMs },
        affinity,
        gate: { kind: 'untraced' },
      })
    const probes = () =>
      readFileSync(log, 'utf8')
        .trim()
        .split('\n')
        .map(
          l =>
            JSON.parse(l) as {
              pid: number
              data: string
              tmp: string
              lab: string | null
              leaky: string | null
              guard: boolean
            },
        )

    const first = await run(probe)
    const firstWarm = completed(first.warm)
    assert.equal(firstWarm.ok, true, firstWarm.tap)
    assert.equal(parseTapOutput(firstWarm.tap).summary.pass, 1)

    const leaked = await run(leak)
    assert.equal(leaked.workerId, first.workerId, 'an untrapped completed file keeps its process')
    assert.deepEqual(warmVerdict(leaked.warm), {
      kind: 'isolation_required',
      violations: [{ operation: 'process.env-leak', detail: 'KOVO_LEAKY' }],
    })

    const second = await run(probe)
    assert.equal(second.workerId, first.workerId)
    const [a, b] = probes()
    assert.equal(a.pid, b.pid, 'same warm process')
    assert.notEqual(a.data, b.data, 'a fresh KOVO_DATA_DIR per file')
    assert.notEqual(a.tmp, b.tmp, 'a fresh TMPDIR per file')
    assert.equal(existsSync(a.data), false, 'the previous file sandbox was removed')
    assert.equal(b.leaky, null, 'the leaked env var was restored before the next file')

    const lab = await run(probe, { kind: 'env-profile', env: { KOVO_ALLOW_LOCAL_LAB: '1' } })
    assert.notEqual(lab.workerId, first.workerId, 'another affinity never reuses a plain process')
    const guard = await run(probe, { kind: 'repo-guard' })
    assert.notEqual(guard.workerId, lab.workerId)
    const [, , labProbe, guardProbe] = probes()
    assert.deepEqual(
      [labProbe.lab, labProbe.guard, guardProbe.lab, guardProbe.guard],
      ['1', false, null, true],
    )
    assert.equal(b.guard, false, 'plain processes load no guard preload')

    const red = await run(failing)
    const redWarm = completed(red.warm)
    assert.equal(warmVerdict(red.warm).kind, 'attributed', 'case failures are judged from the TAP')
    assert.equal(redWarm.ok, false)
    assert.deepEqual(redWarm.fileErrors, [])
    assert.deepEqual(
      redWarm.failures.map(f => f.split(':')[0]),
      ['red case'],
    )
    // Exact parity with an isolated `node --test` run of the same file: counts and per-case TAP statuses.
    const isolated = await spawnIsolatedFastTest(failing, 60_000)
    assert.equal(isolated.kind, 'completed', JSON.stringify(isolated))
    if (isolated.kind === 'completed') assert.deepEqual(redWarm.counts, isolated.counts)
    assert.deepEqual(redWarm.counts, {
      tests: 4,
      pass: 1,
      fail: 1,
      cancelled: 0,
      skipped: 1,
      todo: 1,
    })
    const parsed = parseTapOutput(redWarm.tap)
    assert.deepEqual(
      parsed.cases.map(c => [c.name, c.status]),
      [
        ['green case', 'pass'],
        ['red case', 'fail'],
        ['open todo', 'todo'],
        ['later', 'skipped'],
      ],
    )
    assert.equal(
      typeof redWarm.cpuMs === 'number' && redWarm.cpuMs >= 0,
      true,
      `cpuMs ${redWarm.cpuMs}`,
    )

    const moved = await run(chdir)
    assert.equal(moved.workerId, red.workerId)
    const movedVerdict = warmVerdict(moved.warm)
    assert.equal(movedVerdict.kind, 'isolation_required')
    assert.deepEqual(
      movedVerdict.kind === 'isolation_required'
        ? movedVerdict.violations.map(v => v.operation)
        : [],
      ['process.chdir'],
    )

    // A late async error is a file-level error no TAP case carries (node:test also sets the exit code it trips on).
    const lateWarm = completed((await run(late)).warm)
    assert.match(lateWarm.fileErrors.join('\n'), /late boom/)
    assert.equal(lateWarm.ok, false)
    assert.notEqual(
      warmVerdict(lateWarm).kind,
      'attributed',
      'never judged by its (green) TAP alone',
    )

    const hung = await run(hang, plain, 1_500)
    assert.equal(hung.warm.kind, 'worker_lost')
    assert.equal(hung.warm.kind === 'worker_lost' ? hung.warm.reason : null, 'timeout')
    const after = await run(probe)
    assert.notEqual(
      after.workerId,
      hung.workerId,
      'the timed-out process was retired; the next file starts fresh',
    )
    assert.equal(completed(after.warm).ok, true)

    assert.deepEqual(pool.telemetry, {
      'fast_tests.warm_process_executions': 10,
      'fast_tests.warm_fallbacks': 0,
      'fast_tests.isolation_required': 0,
      'fast_tests.worker_recycles': 0,
      'fast_tests.affinity_evictions': 3,
    })
  })

  test('a skipped describe block is one skipped case; todo, empty and parent blocks add none', async t => {
    const dir = makeTempDir(t, 'kovo-ftp-blocks-')
    const file = join(dir, 'blocks.test.mjs')
    const never = `() => { test('never named', () => {}) }`
    writeFileSync(
      file,
      `import { describe, test } from 'node:test'\ntest('ran', () => {})\n` +
        `describe('by option', { skip: 'no docker' }, ${never})\ndescribe.skip('by method', ${never})\n` +
        `describe('outer', () => {\n  test('inner', () => {})\n  describe('nested', { skip: true }, ${never})\n})\n` +
        `describe('only nested', () => { describe('deep', { skip: true }, ${never}) })\n` +
        `describe('later', { todo: 'tracked' }, () => { test('todo case', () => {}) })\n` +
        `describe('empty todo', { todo: true }, () => {})\ndescribe('empty', () => {})\n` +
        `describe('parent', () => { test('leaf', { skip: true }, () => {}) })\n`,
    )
    const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
    const run = await spawnAsync(t, process.execPath, buildHermeticNodeTestArgs(file), {
      cwd: dir,
      env,
      signal: t.signal,
    })
    assert.equal(run.status, 0, `${run.stdout}\n${run.stderr}`)
    assert.deepEqual(
      parseTapOutput(run.stdout).cases.map(c => [c.name, c.status, c.type]),
      [
        ['ran', 'pass', 'test'],
        ['by option', 'skipped', 'suite'],
        ['by method', 'skipped', 'suite'],
        ['outer > inner', 'pass', 'test'],
        ['outer > nested', 'skipped', 'suite'],
        ['only nested > deep', 'skipped', 'suite'],
        ['later > todo case', 'todo', 'test'],
        ['parent > leaf', 'skipped', 'test'],
      ],
    )
  })

  test('runner e2e: a skipped block is in the file row, and never makes a quarantined case inside it stale', async t => {
    const dir = makeTempDir(t, 'kovo-ftp-skip-')
    const [root, testsDir] = [join(dir, 'root'), join(dir, 'tests')]
    mkdirSync(root)
    mkdirSync(testsDir)
    for (const sub of ['scripts', 'node_modules']) {
      symlinkSync(join(REPO_ROOT, sub), join(root, sub), 'dir')
    }
    const block = `describe('needs docker', { skip: true }, () => { test('boots', () => {}) })\n`
    const head = `import { describe, test } from 'node:test'\n`
    writeFileSync(join(testsDir, 'beside.test.ts'), `${head}test('ran', () => {})\n${block}`)
    writeFileSync(join(testsDir, 'whole.test.ts'), `${head}${block}`)
    writeFileSync(
      join(testsDir, 'pinned.test.ts'),
      `// ${HDR}: own process\n${head}test('ran', () => {})\n${block}`,
    )
    const q = join(dir, 'QUARANTINE.json')
    const entry = {
      file: 'tests/whole.test.ts',
      testName: 'needs docker > boots',
      ownerStream: 'fix-flaky-whole',
      reason: 'flaky boot',
      expires: '2099-01-01',
    }
    writeFileSync(q, JSON.stringify({ version: 2, maxQuarantinedCases: 1, entries: [entry] }))
    const runner = join(root, 'scripts/run-fast-tests.sh')
    const args = [
      '--suites-only',
      '--json',
      '--jobs',
      '2',
      '--tests-dir',
      testsDir,
      '--quarantine',
      q,
    ]
    const res = await spawnAsync(t, 'bash', [runner, ...args], {
      cwd: root,
      env: {
        ...process.env,
        KOVO_FAST_TEST_TIMINGS: '0',
        KOVO_FAST_TEST_COMPILE_CACHE: '0',
        KOVO_NO_FLAKE_RETRY: '1',
        KOVO_CACHE_DIR: join(dir, 'kovo-cache'),
      },
      signal: t.signal,
    })
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
    const p = JSON.parse(res.stdout) as {
      staleEntries: unknown[]
      quarantined: number
      totalSkip: number
      files: Array<{ file: string; mode: string; tests: number; pass: number; skipped: number }>
    }
    assert.deepEqual([p.staleEntries, p.quarantined, p.totalSkip], [[], 1, 3])
    assert.deepEqual(
      p.files.map(f => [f.file, f.mode, f.tests, f.pass, f.skipped]),
      [
        ['tests/beside.test.ts', 'warm', 2, 1, 1],
        ['tests/pinned.test.ts', 'isolated', 2, 1, 1],
        ['tests/whole.test.ts', 'warm', 1, 0, 1],
      ],
    )
  })

  test('unit queue: one unit per file, affected first, then longest expected first', () => {
    const ms: Record<string, number> = {
      'tests/a.test.ts': 10,
      'tests/b.test.ts': 30,
      'tests/c.test.ts': 20,
    }
    const units = S.planFastTestUnits({
      files: Object.keys(ms),
      classOf: f =>
        f === 'tests/c.test.ts' ? { kind: 'isolated', reason: 'x' } : { kind: 'warm' },
      expectedMs: f => ms[f] ?? 0,
      affected: ['tests/a.test.ts'],
    })
    assert.deepEqual(
      units.map(u => [u.kind, u.files, u.affected]),
      [
        ['warm', ['tests/a.test.ts'], true],
        ['warm', ['tests/b.test.ts'], false],
        ['isolated', ['tests/c.test.ts'], false],
      ],
    )
  })

  test('runner e2e: warm by default; trap hits and warm-only failures re-run isolated, loudly', async t => {
    const dir = makeTempDir(t, 'kovo-ftp-e2e-')
    // A shadow root (symlinked scripts/ + node_modules) keeps the runner's benchmarks/results drift snapshot local.
    const root = join(dir, 'root')
    const testsDir = join(dir, 'tests')
    mkdirSync(root)
    mkdirSync(testsDir)
    symlinkSync(join(REPO_ROOT, 'scripts'), join(root, 'scripts'), 'dir')
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(root, 'node_modules'), 'dir')
    writeFileSync(
      join(testsDir, 'pure.test.ts'),
      `${HEAD}test('pure', () => { assert.deepEqual([${PENV}.KOVO_FAST_TEST_JOBS, ${PENV}.KOVO_TEST_CONCURRENCY], ['1', '1']) })\n`,
    )
    writeFileSync(
      join(testsDir, 'lab.test.ts'),
      `${PENV}.KOVO_ALLOW_LOCAL_LAB = '1'\n${HEAD}test('lab', () => { assert.equal(${PENV}.KOVO_ALLOW_LOCAL_LAB, '1') })\n`,
    )
    writeFileSync(
      join(testsDir, 'chdir.test.ts'),
      `${HEAD}test('moves', () => { ${PCHDIR}('/') })\n`,
    )
    // Fails only inside a warm driver (an IPC channel exists there, never in an isolated `node --test` child).
    writeFileSync(
      join(testsDir, 'warm-only-red.test.ts'),
      `${HEAD}test('no ipc', () => { assert.equal(typeof process.send, 'undefined') })\n`,
    )
    writeFileSync(
      join(testsDir, 'pinned.test.ts'),
      `// ${HDR}: pinned to its own process\n${HEAD}test('p', () => { assert.deepEqual([${PENV}.KOVO_FAST_TEST_JOBS, ${PENV}.KOVO_TEST_CONCURRENCY], ['1', '1']) })\n`,
    )
    const q = join(dir, 'QUARANTINE.json')
    writeFileSync(q, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
    const res = await spawnAsync(
      t,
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
        q,
      ],
      {
        cwd: root,
        env: {
          ...process.env,
          KOVO_FAST_TEST_TIMINGS: '0',
          KOVO_FAST_TEST_COMPILE_CACHE: '0',
          KOVO_NO_FLAKE_RETRY: '1',
          KOVO_CACHE_DIR: join(dir, 'kovo-cache'),
          // Nested parallel work inside a test child sizes to its slot weight (1 here), never the parent's budget.
          KOVO_FAST_TEST_JOBS: '7',
          KOVO_TEST_CONCURRENCY: '7',
        },
        signal: t.signal,
      },
    )
    assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
    const p = JSON.parse(res.stdout) as {
      ok: boolean
      files: Array<{
        file: string
        mode: string
        ok: boolean
        limitMs: number
        cpuLimitMs: number | null
        loadPerCore: number | null
      }>
      scheduling: {
        plannedWarmFiles: number
        warmPool: Record<string, number>
        interference: Array<{ file: string }>
        testSlots: { acquisitions: number; hostClaims: number }
      }
    }
    assert.equal(p.ok, true)
    // Each file's report names the wall cap the runner enforces and the load it ended under, warm or isolated.
    const runner = join(root, 'scripts/run-fast-tests.sh')
    const printed = await spawnAsync(t, 'bash', [runner, '--print-timeouts'], {
      cwd: root,
      env: process.env,
      signal: t.signal,
    })
    const budgets = printed.stdout.split('\n').find(l => l.includes('"fileTimeoutMs"'))
    const { fileTimeoutMs, isCi } = JSON.parse(budgets ?? '{}') as {
      fileTimeoutMs: number
      isCi: boolean
    }
    for (const f of p.files) {
      assert.equal(f.limitMs, fileTimeoutMs, f.file)
      // What the pre-queue check allows in processor time (pre-enqueue-test-cpu.mts): without GitHub's longer time.
      assert.equal(f.cpuLimitMs, isCi ? fileTimeoutMs / 2 : fileTimeoutMs, f.file)
      assert.ok(typeof f.loadPerCore === 'number' && f.loadPerCore >= 0, JSON.stringify(f))
    }
    // Host test slots are claimed per lane (--jobs 2) and reused across every warm, isolated and re-queued file.
    assert.ok(
      p.scheduling.testSlots.acquisitions >= p.files.length,
      JSON.stringify(p.scheduling.testSlots),
    )
    assert.ok(p.scheduling.testSlots.hostClaims <= 2, JSON.stringify(p.scheduling.testSlots))
    assert.deepEqual(Object.fromEntries(p.files.map(f => [f.file, [f.mode, f.ok]])), {
      'tests/chdir.test.ts': ['isolated', true],
      'tests/lab.test.ts': ['warm', true],
      'tests/pinned.test.ts': ['isolated', true],
      'tests/pure.test.ts': ['warm', true],
      'tests/warm-only-red.test.ts': ['warm-fallback', true],
    })
    assert.equal(p.scheduling.plannedWarmFiles, 4)
    assert.equal(p.scheduling.warmPool['fast_tests.isolation_required'], 1)
    assert.equal(p.scheduling.warmPool['fast_tests.warm_fallbacks'], 1)
    assert.deepEqual(p.scheduling.interference.map(i => i.file).sort(), [
      'tests/chdir.test.ts',
      'tests/warm-only-red.test.ts',
    ])
    assert.match(
      res.stderr,
      /ISOLATION_REQUIRED tests\/chdir\.test\.ts: process\.chdir; routed to isolated execution/,
    )
    assert.match(res.stderr, /WARM_FALLBACK_RED tests\/warm-only-red\.test\.ts: warm failed/)
  })

  test('a long TMPDIR gives gate-isolated and scoped files the same short sandbox; a nested AF_UNIX socket binds', async t => {
    const dir = makeTempDir(t, 'kovo-parity-')
    const root = join(dir, 'root')
    const longTmp = join(dir, 'long-scratch-root-like-the-one-worker-gate-exports')
    mkdirSync(join(root, 'tests'), { recursive: true })
    mkdirSync(longTmp)
    for (const d of ['scripts', 'node_modules', 'src'])
      symlinkSync(join(REPO_ROOT, d), join(root, d), 'dir')
    const log = join(dir, 'seen.jsonl')
    writeFileSync(
      join(root, 'tests/sock.test.ts'),
      `// ${HDR}: pinned to its own process
import { appendFileSync, mkdirSync, mkdtempSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
test('binds', async () => {
  appendFileSync(${JSON.stringify(log)}, JSON.stringify([tmpdir(), ${PENV}.KOVO_STATE_DIR]) + '\\n')
  const lab = join(mkdtempSync(join(tmpdir(), 'kovo-multirun-lab-')), 'tmp')
  mkdirSync(lab)
  const server = createServer()
  await new Promise((res, rej) => {
    server.once('error', rej)
    server.listen(join(mkdtempSync(join(lab, 'kovo-lab-proxy-')), 'sink.sock'), res)
  })
  await new Promise(res => server.close(res))
})
`,
    )
    const quarantine = join(dir, 'QUARANTINE.json')
    writeFileSync(quarantine, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
    const env = {
      ...process.env,
      TMPDIR: longTmp,
      KOVO_TMPDIR: longTmp,
      KOVO_FAST_TEST_TIMINGS: '0',
      KOVO_FAST_TEST_COMPILE_CACHE: '0',
      KOVO_NO_FLAKE_RETRY: '1',
      KOVO_CACHE_DIR: join(dir, 'kovo-cache'),
    }
    const runner = join(root, 'scripts/run-fast-tests.sh')
    const gateArgs = ['--suites-only', '--json', '--tests-dir', join(root, 'tests')]
    const opts = { cwd: root, env, signal: t.signal }
    for (const args of [
      [runner, ...gateArgs, '--quarantine', quarantine],
      [runner, '--files', 'tests/sock.test.ts'],
    ]) {
      const res = await spawnAsync(t, 'bash', args, opts)
      assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`)
    }
    const seen = readFileSync(log, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as [string, string])
    assert.equal(seen.length, 2, 'one run per runner')
    for (const [i, prefix] of ['kf', 'ks'].entries()) {
      const [tmp, state] = seen[i] as [string, string]
      assert.match(tmp, new RegExp(`^/tmp/kr-\\w{6}/${prefix}-\\w+/t$`))
      assert.equal(state, join(tmp, '..', 's'), 'the state root shares the sandbox')
      assert.equal(existsSync(join(tmp, '..')), false, 'the sandbox is removed after the file')
    }
  })

  for (const os of ['Linux', 'Darwin'] as const)
    test(`the orphan reaper covers /tmp/kf-* processes and stale dirs, never fresh ones (${os})`, async t => {
      const dir = makeTempDir(t, 'kovo-reap-')
      const [bin, tmp] = [join(dir, 'bin'), join(dir, 'tmp')]
      mkdirSync(bin)
      const old = new Date(Date.now() - 3 * 3600_000)
      for (const name of ['kf-stale1', 'kf-fresh1', 'other-1']) {
        mkdirSync(join(tmp, name, 't'), { recursive: true })
        if (name !== 'kf-fresh1') utimesSync(join(tmp, name), old, old)
      }
      // Host boundary only: `uname` names the system, `ps` answers in the columns it is asked for there. It starts one aged and one young runner stand-in (reaped with
      // the script's process group); `find` searches the fixture dir in place of `/tmp`.
      const shim = (name: string, body: string) =>
        writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
      const row = (age: string) =>
        `sleep 60 >/dev/null 2>&1 &\necho "$! ${age} node --test-reporter-destination=/tmp/kf-abc123/r.tap"`
      const [aged, young] = os === 'Linux' ? ['2000', '60'] : ['1 1 S 33:20', '1 1 S 01:00']
      shim('uname', `echo ${os}`)
      shim('ps', `${row(aged)}\n${row(young)}`)
      shim('find', `[ "$1" = /tmp ] || exit 9\nshift\nPATH="\${PATH#*:}" exec find '${tmp}' "$@"`)
      const said: string[] = []
      const env = { ...process.env, PATH: `${bin}:${process.env.PATH}` }
      const run = (script: string) =>
        spawnAsync(t, '/bin/sh', ['-c', script], { cwd: dir, env, signal: t.signal })
      await reapLocalOrphans('local', run, line => said.push(line))
      assert.deepEqual(said, ['[pool-scheduler] ORPHAN_KF_REAPED node=local count=1'])
      assert.deepEqual(
        ['kf-stale1', 'kf-fresh1', 'other-1'].map(n => existsSync(join(tmp, n))),
        [false, true, true],
      )
    })
})

// Moved from the retired tests/cluster-static-runner-and-signal-ledger.test.ts (deleted on main).
describe('fast-test warm admission', () => {
  const PURE_SRC = `${HEAD}test('x', () => { assert.equal(1, 1) })\n`
  const admit = (
    file: string,
    source: string,
    extra: Partial<WarmAdmissionFacts> & { repoGuardMember?: boolean } = {},
  ) => {
    const { repoGuardMember = false, ...facts } = extra
    return warmEligibility({
      ...S.warmSourceFacts({ file, source, repoGuardMember }),
      uiTier: false,
      kernelOrCritical: false,
      learnedIsolate: false,
      ...facts,
    })
  }

  test('scoped KOVO_ALLOW_LOCAL_LAB set/restore and the module constant share one env-profile affinity', () => {
    const scoped = [
      `const prev = ${PENV}.KOVO_ALLOW_LOCAL_LAB`,
      "test('x', () => {",
      `  ${PENV}.KOVO_ALLOW_LOCAL_LAB = '1'`,
      `  try { } finally { if (prev === undefined) delete ${PENV}.KOVO_ALLOW_LOCAL_LAB; else ${PENV}.KOVO_ALLOW_LOCAL_LAB = prev }`,
      '})',
    ].join('\n')
    const lab = {
      kind: 'warm',
      affinity: { kind: 'env-profile', env: { KOVO_ALLOW_LOCAL_LAB: '1' } },
    }
    assert.deepEqual(admit('tests/lab.test.ts', scoped), lab)
    // Same affinity as the module-scope constant profile, so they may share one warm process.
    assert.deepEqual(
      admit('tests/mod.test.ts', `${PENV}.KOVO_ALLOW_LOCAL_LAB = '1'\n${PURE_SRC}`),
      lab,
    )
    assert.deepEqual(admit('tests/p.test.ts', PURE_SRC), {
      kind: 'warm',
      affinity: { kind: 'plain' },
    })

    const indented = (line: string) => `test('x', () => {\n  ${line}\n})\n`
    assert.deepEqual(admit('tests/a.test.ts', indented(`${PENV}.KOVO_ALLOW_LOCAL_LAB = '0'`)), {
      kind: 'isolated',
      reason: 'global:env-flag-value',
    })
    assert.deepEqual(admit('tests/a.test.ts', `${PENV}.KOVO_ALLOW_LOCAL_LAB = '0'\n${scoped}`), {
      kind: 'isolated',
      reason: 'global:env-profile-conflict',
    })
    // Other env writes are contained per file by the driver (diffed, flagged, restored): still warm in the profile.
    assert.deepEqual(
      admit('tests/a.test.ts', `${scoped}\n${indented(`${PENV}.KOVO_DATA_DIR = '/x'`)}`),
      lab,
    )
    // State the driver cannot restore stays isolated.
    const consoleWrite = `${['console', 'log'].join('.')} = () => {}`
    assert.deepEqual(admit('tests/a.test.ts', indented(consoleWrite)), {
      kind: 'isolated',
      reason: 'global:console-assign',
    })
  })

  test('kernel suites run warm only when statically pure; read-only repo guards share the guard affinity', () => {
    const rootHook = `before(() => {})\n${PURE_SRC}`
    assert.deepEqual(admit('tests/kernel-x.test.ts', PURE_SRC), {
      kind: 'warm',
      affinity: { kind: 'plain' },
    })
    assert.deepEqual(admit('tests/kernel-x.test.ts', rootHook), {
      kind: 'isolated',
      reason: 'kernel-or-critical',
    })
    assert.deepEqual(admit('tests/k.test.ts', rootHook, { kernelOrCritical: true }), {
      kind: 'isolated',
      reason: 'kernel-or-critical',
    })
    assert.deepEqual(admit('tests/x.test.ts', rootHook), {
      kind: 'warm',
      affinity: { kind: 'plain' },
    })
    assert.deepEqual(admit('tests/g.test.ts', PURE_SRC, { repoGuardMember: true }), {
      kind: 'warm',
      affinity: { kind: 'repo-guard' },
    })
    const scopedEnv = `import { withEnv } from './helpers/with-env.ts'\n${PURE_SRC}`
    assert.deepEqual(admit('tests/g.test.ts', scopedEnv, { repoGuardMember: true }), {
      kind: 'warm',
      affinity: { kind: 'plain' },
    })
    assert.deepEqual(admit('tests/g.test.ts', PURE_SRC, { learnedIsolate: true }), {
      kind: 'isolated',
      reason: 'learned-interference',
    })
    assert.deepEqual(admit('tests/sim/s.test.ts', PURE_SRC), {
      kind: 'isolated',
      reason: 'path:/sim/',
    })
  })

  test('explicit isolated header isolates the file', () => {
    assert.deepEqual(admit('tests/h.test.ts', `// ${HDR}: binds a fixed port\n${PURE_SRC}`), {
      kind: 'isolated',
      reason: 'header:@isolated',
    })
    assert.deepEqual(admit('tests/h.test.ts', `/**\n * Suite.\n * ${HDR}\n */\n${PURE_SRC}`), {
      kind: 'isolated',
      reason: 'header:@isolated',
    })
    assert.deepEqual(S.parseIsolatedHeader(`/* ${HDR} */\n`), { reason: '' })
    assert.deepEqual(S.parseIsolatedHeader(`// ${HDR}: binds a fixed port\n`), {
      reason: 'binds a fixed port',
    })
    // Only the header counts: a mention deep in a test body or inside a string is not an opt-in.
    assert.equal(S.parseIsolatedHeader(`${'// filler\n'.repeat(500)}// ${HDR}\n`), null)
    assert.equal(admit('tests/h.test.ts', `const s = '${HDR}'\n${PURE_SRC}`).kind, 'warm')
  })

  test('the watches-folder header needs a reason, counts only in the header, and isolates nothing', () => {
    const mark = ['@', 'watches-folder'].join('')
    const parse = (source: string) => parseWatchesFolderHeader(source, 'tests/w.test.ts')
    const withReason = `// ${mark}: waits for a wake\n${PURE_SRC}`
    assert.deepEqual(parse(withReason), { reason: 'waits for a wake' })
    assert.deepEqual(parse(`/**\n * Suite.\n * ${mark}: waits\n */\n`), { reason: 'waits' })
    for (const bare of [`// ${mark}\n${PURE_SRC}`, `// ${mark}:\n`, `/* ${mark} */\n`])
      assert.throws(() => parse(bare), /tests\/w\.test\.ts: @watches-folder needs a reason/)
    assert.equal(parse(PURE_SRC), null)
    assert.equal(parse(`const s = '${mark}'\n`), null)
    assert.equal(parse(`${'// filler\n'.repeat(500)}// ${mark}\n`), null)
    assert.equal(admit('tests/w.test.ts', withReason).kind, 'warm')
  })
})

test('hermetic env: git starts no background maintenance in a test repository', () => {
  const env = buildHermeticTestEnv(join(tmpdir(), 'kf-hermetic-git'))
  const read = spawnSync('git', ['config', '--type=bool', 'maintenance.auto'], {
    env,
    encoding: 'utf8',
  })
  assert.equal(read.stdout, 'false\n', read.stderr)
})

test('hermetic env: a traced parent keeps only its trace preload in NODE_OPTIONS (warm / child handshakes)', () => {
  const trace = resolve(fileURLToPath(import.meta.url), '../../scripts/lib/test-import-trace.mts')
  const href = `${pathToFileURL(trace).href}?gate-unit-token=t1`
  const baseEnv = { NODE_OPTIONS: `--import ./other.mjs --import=${href} --max-old-space-size=64` }
  const env = buildHermeticTestEnv(join(tmpdir(), 'kf-hermetic-trace'), { baseEnv })
  assert.equal(env.NODE_OPTIONS, `--max-old-space-size=2048 --import=${href}`)
  assert.deepEqual(tracerImports(['--import', trace, '--import=./other.mjs']), [
    `--import=${trace}`,
  ])
  assert.equal(
    buildHermeticTestEnv(join(tmpdir(), 'kf-hermetic-trace'), { baseEnv: {} }).NODE_OPTIONS,
    '--max-old-space-size=2048',
  )
})
