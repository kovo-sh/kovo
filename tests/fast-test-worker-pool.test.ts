/**
 * Warm forked-process fast-test pool (`scripts/lib/fast-test-worker-pool.mts` + `fast-test-runner-driver.mts`) +
 * timing spike (`scripts/measure-test-isolation.mts`): file-scoped hook isolation with isolated-run count parity,
 * per-file process-wide state (cpuUsage/pid never shared with a concurrent sibling file), the runtime
 * `IsolationRequired` trap, the red `fast_tests.warm_fallbacks` ratchet, heap-ceiling recycling, a real per-file
 * timeout, and a real-process run of the spike CLI.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, it, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import {
  type FastTestFileOutcome,
  type FastTestWorkerPoolReport,
  runFastTestWorkerPool,
  spawnIsolatedFastTest,
} from '../scripts/lib/fast-test-worker-pool.mts'

const execFileAsync = promisify(execFile)
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HEADER =
  "import { test, describe, it, beforeEach, afterEach, after, mock } from 'node:test'\nimport assert from 'node:assert/strict'\n"

const FIXTURES: Record<string, string> = {
  'hooks-a.test.mjs': [
    'let local = 0',
    'beforeEach(() => { local += 1; globalThis.__kovoFtHookA = (globalThis.__kovoFtHookA ?? 0) + 1 })',
    'afterEach(() => { globalThis.__kovoFtAfterEachA = (globalThis.__kovoFtAfterEachA ?? 0) + 1 })',
    'after(() => { globalThis.__kovoFtAfterA = true })',
    "test('a1', () => assert.equal(local, 1))",
    "test('a2', () => assert.equal(local, 2))",
  ].join('\n'),
  'hooks-b.test.mjs': [
    'const hookA = globalThis.__kovoFtHookA ?? 0',
    'const afterEachA = globalThis.__kovoFtAfterEachA ?? 0',
    "test('b1', () => assert.equal(globalThis.__kovoFtHookA ?? 0, hookA))",
    "test('b1-after-each', () => assert.equal(globalThis.__kovoFtAfterEachA ?? 0, afterEachA))",
    "test('b2', async t => { await t.test('b2.sub', () => assert.equal(globalThis.__kovoFtHookA ?? 0, hookA)) })",
  ].join('\n'),
  'shapes.test.mjs': [
    "describe('suite', () => { it('i1', () => {}); it.skip('i2', () => {}); describe('inner', () => { it('i3', () => {}) }) })",
    "test('t', async t => { await t.test('s1', () => {}); await t.test('s2', { todo: true }, () => {}) })",
  ].join('\n'),
  'chdir.test.mjs':
    "test('chdir', () => { const cwd = process.cwd(); process.chdir('/'); process.chdir(cwd) })",
  'kill-probe.test.mjs':
    "test('liveness probe', () => assert.equal(process.kill(process.pid, 0), true))",
  'umask.test.mjs':
    "test('umask', () => { const prev = process.umask(0o022); process.umask(prev) })",
  'signal.test.mjs':
    "test('signal', () => { const fn = () => {}; process.on('SIGUSR2', fn); process.off('SIGUSR2', fn) })",
  'mock-timers.test.mjs':
    "test('timers', () => { mock.timers.enable({ apis: ['setTimeout'] }); mock.timers.reset() })",
  'env-leak.test.mjs': "test('leaks env', () => { process.env.KOVO_FT_POOL_LEAK = '1' })",
  'env-clean.test.mjs':
    "test('sees restored env', () => assert.equal(process.env.KOVO_FT_POOL_LEAK, undefined))",
  // The driver presents an isolated child's argv/execArgv, but its IPC channel (process.send) is warm-only.
  'warm-only-fail.test.mjs':
    "test('not under the warm driver', () => assert.equal(typeof process.send, 'undefined'))",
  // Rendezvous through marker files so the burn overlaps the quiet file's measurement window on 2 slots.
  'cpu-burn.test.mjs': [
    "import { existsSync, writeFileSync } from 'node:fs'",
    "import { setTimeout as sleep } from 'node:timers/promises'",
    "const dir = new URL('.', import.meta.url)",
    "test('burns cpu while the sibling measures', async () => {",
    "  for (let i = 0; !existsSync(new URL('quiet-ready', dir)); i += 1) { assert.ok(i < 500); await sleep(10) }",
    "  writeFileSync(new URL('burning', dir), '')",
    '  for (const end = Date.now() + 900; Date.now() < end; );',
    '})',
  ].join('\n'),
  'cpu-quiet.test.mjs': [
    "import { existsSync, writeFileSync } from 'node:fs'",
    "import { setTimeout as sleep } from 'node:timers/promises'",
    "const dir = new URL('.', import.meta.url)",
    "test('process.cpuUsage excludes the concurrent sibling file', async () => {",
    "  writeFileSync(new URL('quiet-ready', dir), '')",
    "  for (let i = 0; !existsSync(new URL('burning', dir)); i += 1) { assert.ok(i < 500); await sleep(10) }",
    '  const before = process.cpuUsage()',
    '  await sleep(400)',
    '  const used = process.cpuUsage(before)',
    '  assert.ok(used.user + used.system < 200_000, JSON.stringify(used))',
    '  assert.notEqual(String(process.pid), process.env.KOVO_FT_POOL_PARENT_PID)',
    '})',
  ].join('\n'),
  'real-fail.test.mjs': "test('always fails', () => assert.equal(1, 2))",
  'hang.test.mjs': "test('sync hang', () => { for (;;) {} })",
  'self-kill.test.mjs': "process.kill(process.pid, 'SIGKILL')",
  'bare-exit.test.mjs': "test('never reported', () => {})\nprocess.exit(3)",
}

function fixtureDir(t: TestContext): (name: string) => string {
  const dir = mkdtempSync(join(tmpdir(), 'ftwp-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  for (const [name, body] of Object.entries(FIXTURES))
    writeFileSync(join(dir, name), `${HEADER}${body}\n`)
  return name => join(dir, name)
}

function pool(
  files: string[],
  extra: { workers?: number; heapRecycleBytes?: number; fileTimeoutMs?: number } = {},
) {
  return runFastTestWorkerPool({
    files,
    workers: extra.workers ?? 1,
    heapRecycleBytes: extra.heapRecycleBytes ?? Number.MAX_SAFE_INTEGER,
    fileTimeoutMs: extra.fileTimeoutMs ?? 20_000,
    bootTimeoutMs: 20_000,
    isolate: f => spawnIsolatedFastTest(f, 20_000),
  })
}

const byFile = (r: FastTestWorkerPoolReport, file: string): FastTestFileOutcome => {
  const o = r.outcomes.find(x => x.file === file)
  assert.ok(o, `outcome for ${file}`)
  return o
}

test('concurrent warm files never share process-wide cpuUsage or pid', async t => {
  const f = fixtureDir(t)
  const prev = process.env.KOVO_FT_POOL_PARENT_PID
  process.env.KOVO_FT_POOL_PARENT_PID = String(process.pid)
  t.after(() => {
    if (prev === undefined) delete process.env.KOVO_FT_POOL_PARENT_PID
    else process.env.KOVO_FT_POOL_PARENT_PID = prev
  })
  const report = await pool([f('cpu-burn.test.mjs'), f('cpu-quiet.test.mjs')], { workers: 2 })
  assert.equal(report.ok, true, JSON.stringify(report.outcomes))
  const ids = report.outcomes.map(o => (o.kind === 'warm_pass' ? o.workerId : -1))
  assert.equal(new Set(ids).size, 2, `two distinct warm processes: ${ids}`)
})

test('a sync-hung file loses its process at the file timeout and later files run on a fresh one', async t => {
  const f = fixtureDir(t)
  const report = await runFastTestWorkerPool({
    files: [f('hang.test.mjs'), f('shapes.test.mjs')],
    workers: 1,
    heapRecycleBytes: Number.MAX_SAFE_INTEGER,
    fileTimeoutMs: 400,
    // The fresh replacement process's boot has its own budget: host load slowing it never times out the next file.
    bootTimeoutMs: 20_000,
    isolate: file => spawnIsolatedFastTest(file, 1_000),
  })
  const hang = byFile(report, f('hang.test.mjs'))
  assert.equal(hang.kind, 'fail')
  assert.ok(hang.kind === 'fail')
  assert.equal(hang.warm.kind === 'worker_lost' && hang.warm.reason, 'timeout')
  assert.equal(hang.isolated.kind === 'inconclusive' && hang.isolated.fault, 'timeout')
  const next = byFile(report, f('shapes.test.mjs'))
  assert.equal(next.kind, 'warm_pass', JSON.stringify(next.warm))
  assert.notEqual(next.workerId, hang.workerId)
  assert.equal(report.ok, false)
})

// Independent fixtures (own temp dirs, own pool processes, no env writes): run concurrently. The cpuUsage and
// 400 ms file-timeout tests above stay serial so sibling load never skews their measurement windows.
describe('warm pool contracts', { concurrency: true }, () => {
  it('file-scoped batching keeps top-level hooks per file with isolated assertion-count parity', async t => {
    const f = fixtureDir(t)
    const files = [
      f('hooks-a.test.mjs'),
      f('hooks-b.test.mjs'),
      f('shapes.test.mjs'),
      f('kill-probe.test.mjs'),
    ]
    const report = await pool(files)
    assert.equal(report.ok, true, JSON.stringify(report.outcomes))
    assert.equal(report.telemetry['fast_tests.warm_process_executions'], 4)
    for (const file of files) {
      const o = byFile(report, file)
      assert.equal(o.kind, 'warm_pass')
      if (o.kind !== 'warm_pass') continue
      const isolated = await spawnIsolatedFastTest(file, 20_000)
      assert.equal(isolated.kind, 'completed')
      if (isolated.kind !== 'completed') continue
      assert.deepEqual(o.warm.counts, isolated.counts, `count parity for ${file}`)
    }
    const shapes = byFile(report, f('shapes.test.mjs'))
    assert.ok(shapes.kind === 'warm_pass')
    assert.deepEqual(shapes.warm.counts, {
      tests: 6,
      pass: 4,
      fail: 0,
      cancelled: 0,
      skipped: 1,
      todo: 1,
    })
  })

  it('runtime trap raises IsolationRequired for process-global mutations and routes them isolated', async t => {
    const f = fixtureDir(t)
    const cases = [
      ['chdir.test.mjs', 'process.chdir'],
      ['umask.test.mjs', 'process.umask'],
      ['signal.test.mjs', 'process.signal-listener'],
      ['mock-timers.test.mjs', 'mock.timers'],
    ] as const
    const report = await pool(
      cases.map(([name]) => f(name)),
      { workers: 2 },
    )
    assert.equal(report.ok, true, JSON.stringify(report.outcomes))
    assert.equal(report.telemetry['fast_tests.isolation_required'], cases.length)
    assert.equal(report.telemetry['fast_tests.warm_fallbacks'], 0)
    for (const [name, operation] of cases) {
      const o = byFile(report, f(name))
      assert.equal(o.kind, 'isolation_required', name)
      if (o.kind !== 'isolation_required') continue
      assert.deepEqual(
        o.violations.map(v => v.operation),
        [operation],
      )
      assert.match(o.warm.failures.join('\n'), /IsolationRequired: /)
      assert.equal(
        o.isolated.kind === 'completed' && o.isolated.ok,
        true,
        `${name} passes isolated`,
      )
    }
  })

  it('process.env leaks are flagged and restored before the next file', async t => {
    const f = fixtureDir(t)
    const report = await pool([f('env-leak.test.mjs'), f('env-clean.test.mjs')])
    const leak = byFile(report, f('env-leak.test.mjs'))
    assert.equal(leak.kind, 'isolation_required')
    assert.ok(leak.kind === 'isolation_required')
    assert.deepEqual(leak.violations, [
      { operation: 'process.env-leak', detail: 'KOVO_FT_POOL_LEAK' },
    ])
    assert.equal(byFile(report, f('env-clean.test.mjs')).kind, 'warm_pass')
    assert.equal(report.ok, true)
  })

  it('warm failure that passes isolated is a red warm_fallback, never silently green', async t => {
    const f = fixtureDir(t)
    const report = await pool([
      f('warm-only-fail.test.mjs'),
      f('real-fail.test.mjs'),
      f('shapes.test.mjs'),
    ])
    assert.equal(report.ok, false)
    assert.equal(report.telemetry['fast_tests.warm_fallbacks'], 1)
    assert.equal(byFile(report, f('warm-only-fail.test.mjs')).kind, 'warm_fallback')
    assert.equal(
      byFile(report, f('real-fail.test.mjs')).kind,
      'fail',
      'fails both ways: a real failure, not a fallback',
    )
    assert.equal(byFile(report, f('shapes.test.mjs')).kind, 'warm_pass')
  })

  it('heap ceiling recycles a fresh runner process per file', async t => {
    const f = fixtureDir(t)
    const files = [f('hooks-a.test.mjs'), f('hooks-b.test.mjs'), f('shapes.test.mjs')]
    const report = await pool(files, { heapRecycleBytes: 1 })
    assert.equal(report.ok, true, JSON.stringify(report.outcomes))
    assert.equal(report.telemetry['fast_tests.worker_recycles'], 3)
    assert.equal(new Set(report.outcomes.map(o => o.workerId)).size, 3)
  })

  it('an isolated crash, timeout, or exit without a TAP verdict is inconclusive, never pass or fail', async t => {
    const f = fixtureDir(t)
    const verdict = async (name: string, timeoutMs = 20_000) => {
      const r = await spawnIsolatedFastTest(f(name), timeoutMs)
      return r.kind === 'inconclusive' ? r.fault : `${r.kind}:${r.ok}`
    }
    const [selfKill, bareExit, hang, realFail, shapes] = await Promise.all([
      verdict('self-kill.test.mjs'),
      verdict('bare-exit.test.mjs'),
      verdict('hang.test.mjs', 1_000),
      verdict('real-fail.test.mjs'),
      verdict('shapes.test.mjs'),
    ])
    assert.equal(selfKill, 'crash')
    assert.equal(bareExit, 'no_verdict')
    assert.equal(hang, 'timeout')
    assert.equal(realFail, 'completed:false')
    assert.equal(shapes, 'completed:true')
  })

  it('measure-test-isolation CLI reports boot/import/body breakdown and exits red on a warm fallback', async t => {
    const f = fixtureDir(t)
    const cli = async (...args: string[]) => {
      const argv = [join(REPO_ROOT, 'scripts/measure-test-isolation.mts'), '--json', ...args]
      try {
        const { stdout, stderr } = await execFileAsync(process.execPath, argv, { encoding: 'utf8' })
        return { status: 0, stdout, stderr }
      } catch (err) {
        const e = err as { code?: unknown; stdout?: string; stderr?: string }
        assert.equal(typeof e.code, 'number', String(err))
        return { status: e.code as number, stdout: e.stdout ?? '', stderr: e.stderr ?? '' }
      }
    }
    const [green, red] = await Promise.all([
      cli(f('hooks-a.test.mjs'), f('shapes.test.mjs')),
      cli(f('warm-only-fail.test.mjs')),
    ])
    assert.equal(green.status, 0, green.stderr)
    const report = JSON.parse(green.stdout)
    assert.ok(report.bootMs > 0)
    assert.equal(report.files.length, 2)
    for (const row of report.files) {
      assert.equal(row.warm.kind, 'warm_pass')
      const { wallMs, bootMs, importMs, bodyMs } = row.isolated
      assert.ok(
        wallMs === bootMs + importMs + bodyMs || importMs === 0,
        JSON.stringify(row.isolated),
      )
    }
    assert.equal(report.telemetry['fast_tests.warm_process_executions'], 2)
    assert.equal(red.status, 1)
    assert.equal(JSON.parse(red.stdout).telemetry['fast_tests.warm_fallbacks'], 1)
    assert.match(red.stderr, /WARM_FALLBACK_RED/)
  })
})
