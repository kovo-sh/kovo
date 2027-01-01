/**
 * A backend test file is stopped after its limit in wall time, less the time it waited for a core
 * (`scripts/lib/fast-test-stuck-watch.mts`): the same rule for the isolated child and the warm runner process, over real
 * child processes with a small limit, and every reader of the runner's timeout verdict still reads it as one.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { isPureTimeoutFlake } from '../scripts/lib/ci-heal-dossier.mts'
import { spawnTestChild } from '../scripts/lib/fast-test-spawn.mts'
import {
  createWarmRunnerPool,
  FAST_TEST_WORKER_HEAP_RECYCLE_BYTES,
} from '../scripts/lib/fast-test-worker-pool.mts'
import { classifyFileRun } from '../scripts/lib/fast-test-hang-classifier.mts'
import { gateTimeoutFiles } from '../scripts/lib/kovo-dispatch-unrelated-flake.mts'
import { slowPassLines, slowTestsField } from '../scripts/lib/pre-enqueue-slow-tests.mts'
import { buildHermeticNodeTestArgs, buildHermeticTestEnv } from '../scripts/runtime-profile.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const lib = (name: string) => new URL(`../scripts/lib/${name}`, import.meta.url)
const { osWallClockCommand, isWallClockTimeout } = (await import(
  lib('fast-test-batches.mjs').href
)) as {
  osWallClockCommand(
    file: string,
    args: readonly string[],
    wallMs: number,
    opts: { killAfterMs: number },
  ): { file: string; args: string[]; timeoutMs: number; wrapped: boolean }
  isWallClockTimeout(err: Error | null, wrapped: boolean): boolean
}

const dir = mkdtempSync(join(tmpdir(), 'stuck-'))
const pool = createWarmRunnerPool({
  heapRecycleBytes: FAST_TEST_WORKER_HEAP_RECYCLE_BYTES,
  sandboxRoot: dir,
  repoGuardImports: [],
})
after(async () => {
  await pool.close()
  rmSync(dir, { recursive: true, force: true })
})

const STUCK_MS = 1_500
/**
 * The limit of the busy files on a crowded core. The kernel reports a wait when it ends and the clock credits at most one
 * poll of it, so a wait longer than a poll is partly counted: a longer limit has longer polls and more room for that.
 */
const CROWDED_MS = 3_000
/** Beyond every file here that ends or is stopped as stuck. */
const FAR_MS = 60_000

/** Uses that much CPU time, however long it takes. */
const BURN = `const burn = ms => { const t = process.cpuUsage(); while (process.cpuUsage(t).user + process.cpuUsage(t).system < ms * 1000) {} }
`
const node = (source: string) =>
  `await new Promise(done => spawn(process.execPath, ['-e', ${JSON.stringify(BURN + source)}], { detached: true, stdio: 'ignore' }).on('exit', done))`

function fixture(name: string, body: string): string {
  const file = join(dir, `${name}.test.mjs`)
  writeFileSync(
    file,
    `import { spawn, spawnSync } from 'node:child_process'\nimport { test } from 'node:test'\n${BURN}test('t', async () => {\n${body}\n})\n`,
  )
  return file
}

interface Ended {
  /** `passed`, or the text of the limit that stopped the file. */
  readonly how: string
  readonly wallMs: number
}

async function isolated(file: string, wallMs = FAR_MS, stuckMs = STUCK_MS): Promise<Ended> {
  const sandbox = mkdtempSync(join(dir, 'kf-'))
  const args = buildHermeticNodeTestArgs(file, [
    '--test-force-exit',
    `--test-reporter-destination=${join(sandbox, 'r.tap')}`,
  ])
  const cmd = osWallClockCommand(process.execPath, args, wallMs, { killAfterMs: 300 })
  const res = await spawnTestChild(cmd.file, cmd.args, {
    env: buildHermeticTestEnv(sandbox, {}),
    timeoutMs: cmd.timeoutMs,
    maxOutputBytes: 1024 * 1024,
    stuckMs,
    killGraceMs: 300,
  })
  assert.equal(isWallClockTimeout(res.err, cmd.wrapped), res.err !== null, res.stderr)
  const how = res.err === null ? 'passed' : (res.stuck?.text ?? `${wallMs / 1000}s wall cap`)
  return { how, wallMs: res.ms }
}

async function warm(
  file: string,
  wallMs = FAR_MS,
  stuckMs = STUCK_MS,
): Promise<Ended & { worker: number }> {
  const run = await pool.run({
    file,
    extraEnv: {},
    limits: { stuckMs, wallMs },
    affinity: { kind: 'plain' },
    gate: { kind: 'untraced' },
  })
  const { workerId: worker, warm: r } = run
  if (r.kind === 'completed') {
    assert.equal(r.ok, true, r.tap)
    return { how: 'passed', wallMs: r.wallMs, worker }
  }
  assert.equal(r.reason, 'timeout', r.detail)
  return { how: r.detail.replace('no result at the ', ''), wallMs: r.wallMs, worker }
}

/** macOS keeps no waits for a core: there a file gets a plain wall limit, and the runner says so. */
const MAC = process.platform === 'darwin'
const LEAVES_OUT_WAITS = '1.5s limit that leaves out waits for a core'
const STUCK = MAC ? '1.5s wall cap' : LEAVES_OUT_WAITS
const UNKNOWN = MAC ? 'not known here (macOS keeps none)' : 'unreadable ('

const HANGS = {
  'a hang that keeps polling': 'setInterval(() => {}, 50); await new Promise(() => {})',
  'a silent, idle hang': 'setInterval(() => {}, 1e6); await new Promise(() => {})',
  'a file blocked in Atomics.wait':
    'Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1e9)',
  'an endless loop': 'while (true) {}',
  'a hang that keeps starting and ending processes': `while (true) ${node('')}`,
}
const runners = { isolated, warm }

const stuckFiles = (): void => {
  // One started runner process per warm case below: a plain wall limit (macOS) would count the start of it, too.
  before(async () => {
    const ready = fixture('ready', '')
    const cases = [...Object.keys(HANGS), 'the outer stop']
    const started = await Promise.all(cases.map(() => warm(ready, FAR_MS, FAR_MS)))
    assert.equal(new Set(started.map(s => s.worker)).size, cases.length)
  })

  for (const [name, run] of Object.entries(runners)) {
    for (const [n, [what, body]] of Object.entries(HANGS).entries()) {
      test(`${what} is stopped at the limit (${name})`, async () => {
        const r = await run(fixture(`${name}-hang-${n}`, body))
        assert.equal(r.how, STUCK)
        assert.ok(r.wallMs >= STUCK_MS)
      })
    }

    test(`the outer stop ends a file its own clock has not stopped (${name})`, async () => {
      const file = fixture(`${name}-outer`, HANGS['a silent, idle hang'])
      // Time enough for the start of a runner process, which has the same limits.
      assert.equal((await run(file, 3_000, FAR_MS)).how, '3s wall cap')
    })
  }

  test('without readable waits a file keeps the plain wall limit, said once', async t => {
    const script = `import { spawnTestChild } from ${JSON.stringify(lib('fast-test-spawn.mts').href)}
const one = () => spawnTestChild(process.execPath, ['-e', 'setInterval(() => {}, 50)'], {
  env: process.env, timeoutMs: ${FAR_MS}, maxOutputBytes: 1e6, killGraceMs: 300, stuckMs: ${STUCK_MS} })
console.log(JSON.stringify((await Promise.all([one(), one()])).map(r => [r.err.killed, r.stuck.text])))`
    // Node's permission model denies this process every read outside the repo, so also /proc.
    const args = ['--permission', '--allow-child-process', '--allow-fs-write=*']
    args.push(`--allow-fs-read=${fileURLToPath(new URL('..', import.meta.url))}`)
    args.push('--input-type=module', '-e', script)
    const r = await spawnAsync(t, process.execPath, args, { cwd: dir, signal: t.signal })
    assert.equal(r.status, 0, r.stderr)
    const plain = [true, '1.5s wall cap']
    assert.deepEqual(JSON.parse(r.stdout), [plain, plain], r.stderr)
    const said = r.stderr.split('\n').filter(l => l.startsWith('fast-test-stuck-watch: '))
    assert.equal(said.length, 1, r.stderr)
    assert.ok(said[0]!.startsWith(`fast-test-stuck-watch: waits for a core ${UNKNOWN}`), r.stderr)
  })
}

/** The last core this process may use, or why no file can be pinned to it. */
function pinnableCore(): { readonly core: string } | { readonly skip: string } {
  const r = spawnSync('taskset', ['-cp', String(process.pid)], { encoding: 'utf8' })
  const core = r.stdout?.match(/(\d+)\s*$/)?.[1]
  if (core !== undefined) return { core }
  return { skip: `SKIPPED, NOT TESTED: no taskset (${r.error?.message ?? r.stderr})` }
}
const pin = pinnableCore()
if ('skip' in pin) process.stderr.write(`fast-test-stuck-watch.test: ${pin.skip}\n`)

describe('both runners', { concurrency: true }, () => {
  describe('a stuck file', { concurrency: true }, stuckFiles)
  const crowded = { concurrency: true, skip: 'skip' in pin && pin.skip }
  describe('a busy file on a core it shares with busy processes', crowded, () => {
    const core = 'core' in pin ? pin.core : ''
    const stops: (() => unknown)[] = []
    const host = { defer: (stop: () => unknown) => void stops.push(stop) }
    before(async () => {
      const args = ['-c', core, 'sh', '-c', 'echo up; while :; do :; done']
      const up = Array.from({ length: 9 }, () => {
        const { child } = spawnDisposable(host, 'taskset', args, {
          stdio: ['ignore', 'pipe', 'inherit'],
        })
        return once(child.stdout!, 'data')
      })
      await Promise.all(up)
    })
    after(() => Promise.all(stops.map(stop => stop())))

    // At most a tenth of the core each: 0.45 s of work takes over 4 s. Longer than the limit is all that has to hold: a
    // plain wall clock would have stopped the file.
    const work = `burn(${0.15 * CROWDED_MS})`
    const bodies = {
      'passes far beyond its limit in wall time': work,
      'passes when a child process it waits for does the work': node(work),
    }
    for (const [name, run] of Object.entries(runners)) {
      for (const [n, [what, body]] of Object.entries(bodies).entries()) {
        test(`${what} (${name})`, async () => {
          const pinned = `spawnSync('taskset', ['-acp', '${core}', String(process.pid)])\n${body}`
          const r = await run(fixture(`${name}-crowded-${n}`, pinned), FAR_MS, CROWDED_MS)
          assert.equal(r.how, 'passed')
          assert.ok(r.wallMs > CROWDED_MS, `not crowded: ${r.wallMs}ms`)
        })
      }
    }
  })
})

// Alone, so no other file takes the warm process in between.
test('the clock of a warm file starts at that file', async () => {
  const idle = `await new Promise(done => setTimeout(done, ${CROWDED_MS / 2}))`
  const first = await warm(fixture('idle', idle), FAR_MS, CROWDED_MS)
  assert.equal(first.how, 'passed')
  const next = await warm(fixture('hangs', HANGS['a silent, idle hang']), FAR_MS, CROWDED_MS)
  assert.equal(next.worker, first.worker)
  assert.equal(next.how, STUCK.replace('1.5s', '3s'))
  // With the time of the first file on its clock it would have been stopped sooner, however busy the host is.
  assert.ok(next.wallMs >= CROWDED_MS, `${next.wallMs}ms`)
})

test('every reader of a timeout verdict reads each limit as one', () => {
  const file = 'tests/x.test.ts'
  const failed = 'TAP version 13\nnot ok 1 - slow case\n1..1\n'
  for (const text of [LEAVES_OUT_WAITS, '55s wall cap', '600s wall cap']) {
    const row = `  FAIL ${file} (1 unlisted / 1 cases, 60000ms) — <timeout> — TIMEOUT (>55s) killed at the ${text}`
    assert.deepEqual([...gateTimeoutFiles(row)], [file], text)
    assert.equal(isPureTimeoutFlake({ log: row, failedSteps: ['Run fast tests'] }), true, text)
    const exit = { kind: 'timed_out', detail: text } as const
    const verdict = classifyFileRun({
      file,
      tapText: failed,
      exit,
      openHandles: [],
      timeoutSec: 55,
    })
    assert.equal(
      verdict.line,
      `TEST_TIMEOUT ${file}: suite still running at the ${text} (killed); 1 case(s) failed before the kill: slow case`,
    )
    // The case that failed before the kill is no timeout, so the file is none either.
    assert.deepEqual([...gateTimeoutFiles(verdict.line)], [])
  }
})

test('a file that passed after more than its limit gets one line the slow-test report reads', () => {
  const ran = { ok: true, ms: 130_000, cpuMs: 31_000, limitMs: 55_000, loadPerCore: 2.5 }
  const lines = slowPassLines([
    { ...ran, file: 'tests/slow.test.ts' },
    { ...ran, file: 'tests/quick.test.ts', ms: 55_000 },
    { ...ran, file: 'tests/failed.test.ts', ok: false },
  ])
  assert.deepEqual(lines, [
    'GATE_FILE_SLOW {"file":"tests/slow.test.ts","ms":130000,"cpuMs":31000,"limitMs":55000,"loadPerCore":2.5}',
  ])
  const row: unknown = JSON.parse(lines[0].slice('GATE_FILE_SLOW '.length))
  const { slowTests } = slowTestsField([row])
  assert.deepEqual(slowTests, [
    { file: 'tests/slow.test.ts', ms: 130_000, limitMs: 55_000, loadPerCore: 2.5 },
  ])
})
