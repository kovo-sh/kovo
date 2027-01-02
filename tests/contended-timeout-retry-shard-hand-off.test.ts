/**
 * A file that timed out on an overloaded shard of a split merge gate gets no second run there, whichever retry asks
 * (lib/contended-timeout-retry.mts `overloadedHandOff`): the run on another worker decides it. Replays the gate of
 * 2027-01-01 09:00 UTC, where the overlap retry ran such a file again on the same worker, its child was killed there,
 * and the pass on another worker no longer counted (`decides=fail_stands`).
 *
 * Worker 1 is the real runner over fixture files; only its clock and its load average are set, at the OS edge. Its log
 * goes through the coordinator's real cross-host retry, whose second worker answers with a canned gate log.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { availableParallelism, tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

import { LOCAL_SHARD_HOST } from '../scripts/lib/gate-batch-dispatch.mts'
import {
  defaultShardedGateDeps,
  type Shard,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'
import {
  retryFailedShardCrossHost,
  timedOutShard,
} from '../scripts/lib/sharded-gate-cross-host-retry.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const SLOW = 'tests/slow.test.ts'
const BROKEN = 'tests/broken.test.ts'
const QUICK = 'tests/quick.test.ts'
const CASE_LIMIT = 'tests/case-limit.test.ts'
const ISOLATED = '// @isolated: its own process\n'

/** Fixture files that note each of their runs. `slow` hangs in its first run and is killed in any later one. */
const source = (dir: string, file: string, head: string): string => {
  const ran = JSON.stringify(join(dir, `ran-${file.replace(/\W/g, '-')}`))
  const body = {
    [SLOW]: `if (runs > 1) process.kill(process.pid, 'SIGKILL')
  await new Promise(r => setTimeout(r, 60_000))`,
    [CASE_LIMIT]: `await new Promise(r => setTimeout(r, 60_000))`,
    [BROKEN]: `throw new Error('broken')`,
    [QUICK]: `await new Promise(r => setTimeout(r, 300))`,
  }[file]
  return `${head}import { appendFileSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
test('t', { timeout: ${file === CASE_LIMIT ? 500 : 60_000} }, async () => {
  appendFileSync(${ran}, 'x')
  const runs = readFileSync(${ran}, 'utf8').length
  ${body}
})
`
}

interface WorkerOne {
  readonly files: readonly string[]
  readonly loadPerCore: number
  readonly shard: boolean
  readonly warm: boolean
}

/** Worker 1's gate log, and how often each file ran there. */
async function workerOne(t: TestContext, o: WorkerOne) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-hand-off-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const tests = join(dir, 'tests')
  mkdirSync(tests)
  for (const f of o.files) writeFileSync(join(dir, f), source(dir, f, o.warm ? '' : ISOLATED))
  const quarantine = join(dir, 'QUARANTINE.json')
  writeFileSync(quarantine, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
  // The runner process alone (a script on stdin has no argv[1]): its clock runs 30x, so its 55 s limit ends in seconds.
  const edge = join(dir, 'edge.mjs')
  writeFileSync(
    edge,
    `import os from 'node:os'
import { syncBuiltinESMExports } from 'node:module'
if (process.argv[1] === undefined) {
  os.loadavg = () => Array(3).fill(${o.loadPerCore * availableParallelism()})
  syncBuiltinESMExports()
  const now = performance.now.bind(performance)
  performance.now = () => now() * 30
}
`,
  )
  const args = ['--suites-only', '--jobs', '2', '--tests-dir', tests, '--quarantine', quarantine]
  const r = await spawnAsync(t, 'bash', ['scripts/run-fast-tests.sh', ...args], {
    cwd: process.cwd(),
    signal: t.signal,
    env: hermeticHostEnv(join(dir, 'host'), {
      NODE_OPTIONS: `--import=${edge}`,
      KOVO_FAST_TEST_TIMINGS: '0',
      KOVO_FAST_TEST_COMPILE_CACHE: '0',
      ...(o.shard ? { KOVO_GATE_SHARD_CHILD: '1' } : {}),
      ...(o.warm ? {} : { KOVO_WARM_POOL: '0' }),
    }),
  })
  assert.equal(r.status, 1, `${r.stdout}${r.stderr}`)
  const log = [
    r.stderr,
    r.stdout,
    'worker-gate: FAILED_PHASES=fast behavioral suites / quarantine / orphan check',
    'worker-gate: FAIL (1s)',
    '',
  ].join('\n')
  const ran = (f: string) => {
    const path = join(dir, `ran-${f.replace(/\W/g, '-')}`)
    return existsSync(path) ? readFileSync(path, 'utf8').length : 0
  }
  return { dir, log, runs: Object.fromEntries(o.files.map(f => [f, ran(f)])) }
}

/** What the coordinator makes of worker 1's log when worker 2 runs its failing files and `failing` fail there. */
async function workerTwo(dir: string, log: string, failing: readonly string[]) {
  const node = (i: number) => ({
    name: `kovo-worker-${i}`,
    host: LOCAL_SHARD_HOST,
    leaseId: `L${i}`,
    capacity: 8,
  })
  const failed: Shard = {
    node: node(1),
    spec: '1/2',
    role: 'tests',
    logPath: join(dir, 'shard.log'),
    files: [],
    token: 'token',
    alone: false,
  }
  const run = {
    req: { label: 'batch' } as ShardedGateRequest,
    deps: { ...defaultShardedGateDeps(), log: () => {} },
    spawn: (shard: Shard) => {
      const ok = shard.files.filter(f => !failing.includes(f))
      const rows = shard.files
        .filter(f => failing.includes(f))
        .map(f => `  FAIL ${f} (1 unlisted / 1 cases, 9ms) — t — broken`)
      const lines = [
        `GATE_FILE_MS ${JSON.stringify(Object.fromEntries(ok.map(f => [f, 24_000])))}`,
        ...rows,
        `worker-gate: ${rows.length > 0 ? 'FAIL' : 'PASS'} (24s)`,
      ]
      writeFileSync(shard.logPath, `${lines.join('\n')}\n`)
      return { done: Promise.resolve(rows.length > 0 ? 1 : 0), cancel: () => {} }
    },
  }
  return retryFailedShardCrossHost(run, failed, log, { first: async () => node(2), last: null })
}

const OVERLOADED = { loadPerCore: 3, shard: true, warm: false } as const

describe('timeouts of an overloaded shard', { concurrency: true }, () => {
  test('a timeout on an overloaded shard runs once there, and the other worker decides it', async t => {
    const files = [SLOW, QUICK]
    const { dir, log, runs } = await workerOne(t, { files, ...OVERLOADED })
    assert.deepEqual(runs, { [SLOW]: 1, [QUICK]: 1 }, log)
    assert.match(log, /^CONTENDED_RETRY_CROSS_HOST file=tests\/slow\.test\.ts /m)
    assert.match(log, /^GATE_FILE_FAIL_CAUSE .*slow\.test\.ts","cause":"timeout"}$/m)
    assert.doesNotMatch(log, /FLAKE_RETRY_FAIL/)

    // The shard is held, so the gate goes on once the file passes elsewhere.
    assert.deepEqual(timedOutShard(log, files), { failing: [SLOW], passed: [QUICK], rest: [] })
    const passed = await workerTwo(dir, log, [])
    assert.equal(passed.kind, 'host_cleared', passed.section)
    assert.match(passed.section, /passed=1 failed_again=0 overloaded=1 .*decides=host_cleared/)

    const again = await workerTwo(dir, log, [SLOW])
    assert.equal(again.kind, 'fail_stands', again.section)
    assert.match(again.section, /passed=0 failed_again=1 overloaded=1 .*decides=fail_stands/)
  })

  test('a real failure beside the timeout fails the branch, whatever the other worker says', async t => {
    const files = [SLOW, BROKEN]
    const { dir, log, runs } = await workerOne(t, { files, ...OVERLOADED })
    assert.equal(runs[SLOW], 1, log)
    assert.match(log, /^FLAKE_RETRY_FAIL: tests\/broken\.test\.ts /m)
    assert.equal(timedOutShard(log, files), null, 'not held: the gate fails at once')
    assert.equal((await workerTwo(dir, log, [])).kind, 'fail_stands')
  })

  test('a warm file that timed out on an overloaded shard gets no isolated run there', async t => {
    const { dir, log, runs } = await workerOne(t, { files: [SLOW], ...OVERLOADED, warm: true })
    assert.match(log, /file limit of its warm run: no result at the /)
    assert.deepEqual(runs, { [SLOW]: 1 }, log)
    assert.equal((await workerTwo(dir, log, [])).kind, 'host_cleared')
    const byCase = await workerOne(t, { files: [CASE_LIMIT], ...OVERLOADED, warm: true })
    assert.match(byCase.log, /1 file\(s\) ran warm, 0 ran isolated/)
    assert.deepEqual(byCase.runs, { [CASE_LIMIT]: 1 }, byCase.log)
  })

  test('only an overloaded shard hands off: an unsplit run and a shard with free cores keep their retry', async t => {
    const files = [SLOW, QUICK]
    const ranSlow = async (o: Partial<WorkerOne>) =>
      (await workerOne(t, { files, ...OVERLOADED, ...o })).runs[SLOW]
    assert.deepEqual(
      await Promise.all([ranSlow({}), ranSlow({ shard: false }), ranSlow({ loadPerCore: 0.5 })]),
      [1, 2, 2],
    )
  })
})
