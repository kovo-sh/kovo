/**
 * Overloaded-host contended timeouts still get exactly one real re-run (scripts/lib/contended-timeout-retry.mts),
 * end to end through the REAL scripts/run-fast-tests.sh. An unsharded caller (worker gate, pre-enqueue check, local
 * run: no `KOVO_GATE_SHARD_CHILD`) has no cross-host runner, so a timeout-only failure on an overloaded node re-runs
 * once here at concurrency=1 and its result decides the file; a merge-batch shard child (`KOVO_GATE_SHARD_CHILD=1`)
 * hands it to the coordinator's cross-host retry instead. Hermetic, < 5s: an `os.loadavg` preload stands in for load
 * 58 on 32 cores (scaled to this host's cores) and a 300ms per-case budget for the starved run.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const HDR = ['@', 'isolated'].join('')
// Times out (per-case 300ms budget) on its first execution and passes on any later run; counts its runs.
const TIMES_OUT_ONCE = [
  `// ${HDR}: deliberately run-order-dependent fixture`,
  "import { appendFileSync, existsSync, readFileSync } from 'node:fs'",
  "import { setTimeout as sleep } from 'node:timers/promises'",
  "import { test } from 'node:test'",
  "test('slow on first run', { timeout: 300 }, async () => {",
  "  const seen = existsSync(__RUNS__) && readFileSync(__RUNS__, 'utf8').length > 0",
  "  appendFileSync(__RUNS__, 'x')",
  '  if (!seen) await sleep(1500)',
  '})',
].join('\n')
const ALWAYS_TIMES_OUT = TIMES_OUT_ONCE.replace('if (!seen) await sleep(1500)', 'await sleep(1500)')

type Caller = 'unsharded' | 'shard_child'

function run(t: TestContext, fixture: string, caller: Caller) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-contended-overload-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'root')
  const testsDir = join(root, 'tests')
  mkdirSync(testsDir, { recursive: true })
  symlinkSync(join(REPO_ROOT, 'scripts'), join(root, 'scripts'), 'dir')
  symlinkSync(join(REPO_ROOT, 'node_modules'), join(root, 'node_modules'), 'dir')
  const runsPath = join(dir, 'runs')
  writeFileSync(runsPath, '')
  writeFileSync(
    join(testsDir, 'subject.test.ts'),
    `${fixture.replaceAll('__RUNS__', JSON.stringify(runsPath))}\n`,
  )
  const qPath = join(dir, 'QUARANTINE.json')
  writeFileSync(qPath, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
  const overloaded = join(dir, 'overloaded.mjs')
  writeFileSync(
    overloaded,
    "import os from 'node:os'\nimport { syncBuiltinESMExports } from 'node:module'\n" +
      'const n = os.availableParallelism()\nos.loadavg = () => [(n * 58) / 32, n, n]\nsyncBuiltinESMExports()\n',
  )
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_FAST_TEST_TIMINGS: '0',
    KOVO_STATE_DIR: join(dir, 'state'),
    KOVO_FLAKE_LEDGER: join(dir, 'flake-ledger.jsonl'),
    KOVO_NO_FLAKE_RETRY: '',
    NODE_OPTIONS: `--import=${overloaded}`,
  }
  delete env.KOVO_GATE_SHARD_CHILD
  if (caller === 'shard_child') env.KOVO_GATE_SHARD_CHILD = '1'
  const res = spawnSync(
    'bash',
    [
      join(root, 'scripts/run-fast-tests.sh'),
      '--suites-only',
      '--json',
      '--jobs',
      '1',
      '--tests-dir',
      testsDir,
      '--quarantine',
      qPath,
    ],
    { cwd: root, env, encoding: 'utf8', timeout: 60_000 },
  )
  const parsed = JSON.parse(res.stdout) as { ok: boolean; files: { mode: string; ok: boolean }[] }
  return {
    status: res.status,
    stderr: res.stderr,
    parsed,
    runs: readFileSync(runsPath, 'utf8').length,
  }
}

describe('overloaded host: contended timeouts get one real re-run', { concurrency: 3 }, () => {
  test('unsharded caller: a timeout that passes its same-node concurrency=1 re-run -> ok', t => {
    const r = run(t, TIMES_OUT_ONCE, 'unsharded')
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.parsed.ok, true)
    assert.equal(r.parsed.files[0]?.mode, 'contended-retry')
    assert.equal(r.runs, 2, 'exactly one re-run')
    assert.match(
      r.stderr,
      /^CONTENDED_RETRY_OVERLOADED_RERUN file=tests\/subject\.test\.ts host=\S+ load_per_core=1\.81 overload_per_core=1 /m,
    )
    assert.match(r.stderr, /^CONTENTION_FLAKE_CLEARED file=tests\/subject\.test\.ts retryMs=\d+$/m)
    assert.doesNotMatch(r.stderr, /CONTENDED_RETRY_CROSS_HOST/)
  })

  test('unsharded caller: the first failed re-run fails closed', t => {
    const r = run(t, ALWAYS_TIMES_OUT, 'unsharded')
    assert.equal(r.status, 1, r.stderr)
    assert.equal(r.parsed.ok, false)
    assert.equal(r.runs, 2, 'exactly one re-run')
    assert.match(
      r.stderr,
      /^CONTENTION_FLAKE_RETRY_FAIL file=tests\/subject\.test\.ts timed out again/m,
    )
  })

  test('shard child: no same-node re-run, hand-off to the coordinator cross-host retry', t => {
    const r = run(t, TIMES_OUT_ONCE, 'shard_child')
    assert.equal(r.status, 1, r.stderr)
    assert.equal(r.runs, 1, 'the overloaded node never re-runs it')
    assert.match(
      r.stderr,
      /^CONTENDED_RETRY_CROSS_HOST file=tests\/subject\.test\.ts host=\S+ load_per_core=1\.81 overload_per_core=1 /m,
    )
    assert.doesNotMatch(r.stderr, /CONTENTION_FLAKE_(?:CLEARED|RETRY_FAIL)/)
  })
})
