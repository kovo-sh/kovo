/**
 * Rung-1 (<5s) guards for the merge-gate speedup (MERGE-SPEEDUP-5):
 *   - a merge gate's code diff selects only the importers of the changed module + the always-on kernel spine, plus
 *     every opaque-dependency suite; a protected path or a kernel-tagged test keeps the full lane; non-merge gates
 *     (no KOVO_MERGE_STREAM_BASE) take the same graph lane (real `worker-gate.sh --print-plan`);
 *   - LPT balancing over gate timings spreads the long suites one per shard, unknown files weigh the median, and a
 *     missing timings store is tolerated; `GATE_FILE_MS` harvest round-trips into the store;
 *   - a base-cache miss still runs the full `tsc` (never skipped) via incremental-tsc.mts and the next gate hits it;
 *   - `gate-timing-report.mts` prints the `GATE_TIMING` line and reports per-phase timings + the critical path;
 *   - the sharded-gate planner turns a merge graph plan into timing-balanced explicit shard lists (exact cover) and a
 *     shard child runs exactly its `--shard-files` list.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { selectMergeGateTests } from '../scripts/lib/gate-graph-select.mts'
import {
  balanceShards,
  balanceShardsByCapacity,
  harvestGateLogTimings,
  medianExpectedMs,
  readGateTimings,
} from '../scripts/lib/gate-shard-balance.mts'
import {
  defaultShardedGateDeps,
  shardGateCmd,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'
import { shipGateTscHelper, writeStubTypescript } from './helpers/gate-tsc-fixture.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const REPORT = join(ROOT, 'scripts/lib/gate-timing-report.mts')

function scratch(t: TestContext, prefix: string): string {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const dir = realpathSync(mkdtempSync(join(base, prefix)))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function write(path: string, content: string, mode?: number) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content, mode === undefined ? undefined : { mode })
}

/** Real child process, merged stdout+stderr (sync: no handle outlives the test). */
async function exec(cmd: string, args: string[], cwd: string, env: NodeJS.ProcessEnv) {
  const r = spawnSync(cmd, args, { cwd, env, timeout: 4_000, encoding: 'utf8' })
  if (r.error) throw r.error
  return { status: r.status, stdout: r.stdout, output: `${r.stdout}${r.stderr}` }
}

/** Mini repo: alpha imports m, beta imports other, opaque reaches a non-literal import(), kernel-parity-pin always runs. */
function graphRepo(t: TestContext) {
  const repo = scratch(t, 'merge-gate-graph-')
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
  const put = (path: string, content: string) => write(join(repo, path), content)
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Gate Test')
  git('config', 'user.email', 'gate-test@example.invalid')
  put('.gitignore', '/node_modules/\n/.kovo/\n')
  put('src/m.ts', 'export const m = 1\n')
  put('src/other.ts', 'export const other = 2\n')
  put('src/dyn.ts', 'export const load = (name: string) => import(name)\n')
  put('src/server/storage/s.ts', 'export const s = 3\n')
  put('tests/alpha.test.ts', "import { m } from '../src/m.ts'\nvoid m\n")
  put('tests/beta.test.ts', "import { other } from '../src/other.ts'\nvoid other\n")
  put('tests/opaque.test.ts', "import { load } from '../src/dyn.ts'\nvoid load\n")
  put('tests/kernel-parity-pin.test.ts', 'export {}\n')
  for (const name of ['gamma', 'delta', 'eps']) put(`tests/${name}.test.ts`, 'export {}\n')
  mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
  copyFileSync(join(ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
  symlinkSync(
    join(ROOT, 'scripts/lib/gate-graph-select.mts'),
    join(repo, 'scripts/lib/gate-graph-select.mts'),
  )
  for (const name of ['gen-kernel-manifest.ts', 'test-tiers.ts'])
    symlinkSync(join(ROOT, 'scripts', name), join(repo, 'scripts', name))
  put('scripts/kernel-manifest.json', '{"version":1,"files":["scripts/protected.mts"]}\n')
  put('scripts/protected.mts', 'export {}\n')
  git('add', '-A')
  git('commit', '-qm', 'base')
  git('checkout', '-qb', 'batch')
  return { repo, git, put }
}

test('merge-gate graph selection: importers of M + kernel spine + opaque; protected/kernel-tagged -> full', async t => {
  const { repo, put } = graphRepo(t)
  put('src/m.ts', 'export const m = 10\n')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_FULL: '0',
    KOVO_GATE_SLICED: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_GATE_BASE_REF: 'main',
  }
  delete env.NODE_TEST_CONTEXT
  const plan = async (extra: NodeJS.ProcessEnv) => {
    const res = await exec('bash', ['scripts/worker-gate.sh', '--print-plan'], repo, {
      ...env,
      ...extra,
    })
    assert.equal(res.status, 0, res.output)
    return JSON.parse(res.stdout) as {
      mode: string
      fastTestMode: string
      scopedTestFiles: string[]
      runTsc: boolean
    }
  }
  const merge = await plan({ KOVO_MERGE_STREAM_BASE: 'main' })
  assert.equal(merge.mode, 'graph')
  assert.equal(merge.fastTestMode, 'scoped')
  assert.equal(merge.runTsc, true, 'typecheck still runs on the graph lane')
  assert.deepEqual(merge.scopedTestFiles, [
    'tests/alpha.test.ts',
    'tests/kernel-parity-pin.test.ts',
    'tests/opaque.test.ts',
  ])
  const standalone = await plan({ KOVO_MERGE_STREAM_BASE: '' })
  assert.equal(standalone.mode, 'graph', 'non-merge gates take the graph lane too')
  assert.deepEqual(standalone.scopedTestFiles, merge.scopedTestFiles)

  // The storage layer is graph-scoped like any other code (the post-merge full sweep backstops the landing).
  put('src/server/storage/s.ts', 'export const s = 30\n')
  const storage = selectMergeGateTests(repo, ['src/m.ts', 'src/server/storage/s.ts'], 'main')
  assert.equal(storage.kind, 'graph', storage.reason)
  const viaGate = await plan({ KOVO_MERGE_STREAM_BASE: 'main' })
  assert.equal(viaGate.mode, 'graph', 'a storage edit takes the graph lane')
  put('.github/workflows/ci.yml', 'on: push\n')
  assert.equal(
    (await plan({ KOVO_MERGE_STREAM_BASE: 'main' })).mode,
    'full',
    'a protected path takes the full lane',
  )
  rmSync(join(repo, '.github'), { recursive: true, force: true })

  put('tests/beta.test.ts', "// @kernel\nimport { other } from '../src/other.ts'\nvoid other\n")
  const tagged = selectMergeGateTests(repo, ['src/m.ts', 'tests/beta.test.ts'], 'main')
  assert.deepEqual(
    [tagged.kind, tagged.reason],
    ['full', 'touches kernel-tagged test: tests/beta.test.ts'],
  )
})

test('LPT balance: 3 long files land on 3 shards; unknown -> median; missing store tolerated; harvest round-trips', async t => {
  const dir = scratch(t, 'merge-gate-balance-')
  const long = ['tests/l1.test.ts', 'tests/l2.test.ts', 'tests/l3.test.ts']
  const short = Array.from({ length: 6 }, (_, i) => `tests/s${i}.test.ts`)
  const timings = new Map<string, number>([
    ...long.map(f => [f, 60_000] as const),
    ...short.map(f => [f, 1_000] as const),
  ])
  const shards = await balanceShards([...short, ...long], 3, timings)
  assert.equal(shards.length, 3)
  for (const s of shards)
    assert.equal(s.files.filter(f => long.includes(f)).length, 1, JSON.stringify(shards))
  assert.deepEqual(
    shards.map(s => s.expectedMs),
    [62_000, 62_000, 62_000],
  )

  const expected = medianExpectedMs(
    new Map([
      ['tests/a.test.ts', 100],
      ['tests/b.test.ts', 300],
      ['tests/c.test.ts', 900],
    ]),
  )
  assert.equal(expected('tests/unknown.test.ts'), 300)
  assert.equal(expected('tests/c.test.ts'), 900)

  const store = join(dir, 'state', 'gate-test-timings.json')
  assert.equal(readGateTimings(store).size, 0, 'missing store is tolerated')
  const byCount = await balanceShards(short, 3, readGateTimings(store))
  assert.deepEqual(
    byCount.map(s => s.files.length),
    [2, 2, 2],
  )
  await assert.rejects(
    balanceShards(['tests/x.test.ts; rm -rf /'], 1, timings),
    /unsafe fast-test path/,
  )

  const log = join(dir, 'gate.log')
  write(log, `noise\nGATE_FILE_MS {"tests/a.test.ts":1234,"../evil":5}\nGATE_FILE_MS not-json\n`)
  assert.equal(harvestGateLogTimings(log, store), 1)
  assert.deepEqual([...readGateTimings(store)], [['tests/a.test.ts', 1234]])
})

const seedJson = (marker: string) =>
  JSON.stringify({ version: '5.9.3', fileNames: ['../source.ts'], marker })

/** Fixture worktree running the real gate in --preflight with a stub compiler that records what it started from. */
function tscRepo(t: TestContext) {
  const dir = scratch(t, 'merge-gate-tsc-tree-')
  const repo = join(dir, 'repo')
  const nm = join(repo, 'node_modules')
  // incremental-tsc.mts runs `node node_modules/typescript/bin/tsc`: snapshot the seed it got, write a green one.
  writeStubTypescript(
    nm,
    [
      'const fs = require("node:fs")',
      'fs.writeFileSync("tsc-ran", "")',
      'const i = args.indexOf("--tsBuildInfoFile")',
      'if (i < 0) process.exit(64)',
      'if (fs.existsSync(args[i + 1])) fs.copyFileSync(args[i + 1], "seen.json")',
      `fs.writeFileSync(args[i + 1], ${JSON.stringify(seedJson('green'))})`,
    ].join('\n'),
  )
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'fixture')
  write(join(repo, '.gitignore'), '/node_modules/\n/.kovo/\n/bin/\n/seen.json\n/tsc-ran\n')
  write(join(repo, 'tsconfig.json'), JSON.stringify({ files: ['source.ts'] }))
  write(join(repo, 'package-lock.json'), '{"lockfileVersion":3}\n')
  write(join(repo, 'source.ts'), 'export const value = 1\n')
  git('add', '-A')
  git('-c', 'user.name=Gate', '-c', 'user.email=gate@example.com', 'commit', '-qm', 'x')
  mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
  copyFileSync(join(ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
  shipGateTscHelper(repo)
  symlinkSync(
    join(ROOT, 'scripts/lib/gate-timing-report.mts'),
    join(repo, 'scripts/lib/gate-timing-report.mts'),
  )
  write(
    join(repo, 'bin/node'),
    'case "$1" in scripts/check-*) ;; *) exec "$GATE_TEST_NODE" "$@" ;; esac\n',
    0o755,
  )
  const cacheDir = join(dir, 'tsc-cache')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: join(dir, 'home'),
    PATH: [join(repo, 'bin'), process.env.PATH].join(delimiter),
    KOVO_TMPDIR: join(dir, 'scratch'),
    KOVO_GATE_FULL: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_GATE_BASE_REF: 'HEAD',
    KOVO_TSC_CACHE_DIR: cacheDir,
    KOVO_TSC_INCREMENTAL: '1',
    KOVO_PREFLIGHT_SKIP_TESTS: '1',
    GATE_TEST_NODE: process.execPath,
  }
  for (const key of [
    'KOVO_GATE_TSC_CACHE',
    'KOVO_TSC_CACHE_FILE',
    'KOVO_NO_TSC_CACHE',
    'NODE_TEST_CONTEXT',
    'KOVO_MERGE_STREAM_BASE',
  ])
    delete env[key]
  const gate = () => exec('bash', ['scripts/worker-gate.sh', '--preflight'], repo, env)
  return { repo, cacheDir, gate }
}

test('typecheck: a base-cache miss runs the full tsc (never skips), publishes, and the next gate seeds from it', async t => {
  const { repo, cacheDir, gate } = tscRepo(t)
  const res = await gate()
  assert.equal(res.status, 0, res.output)
  assert.match(res.output, /typecheck: seed=cold tree=[0-9a-f]{12}/)
  assert.ok(existsSync(join(repo, 'tsc-ran')), 'tsc ran on a cache miss')
  assert.ok(!existsSync(join(repo, 'seen.json')), 'cold: tsc started without any buildinfo')
  assert.match(res.output, /PASS: typecheck/)
  assert.match(res.output, /^GATE_TIMING phases=\S*typecheck:\d+\.\d\S* selected=0\/0 shards=-$/m)
  assert.match(
    readdirSync(join(cacheDir, 'tsc-cache')).join(),
    /^[0-9a-f]{64}\.tsbuildinfo$/,
    'green buildinfo published under the base key',
  )

  const hit = await gate()
  assert.equal(hit.status, 0, hit.output)
  assert.match(hit.output, /typecheck: seed=base-cache tree=[0-9a-f]{12}/)
  assert.equal(
    JSON.parse(readFileSync(join(repo, 'seen.json'), 'utf8')).marker,
    'green',
    hit.output,
  )
})

test('gate-timing-report CLI: GATE_TIMING line and per-phase report with the critical path', async t => {
  const dir = scratch(t, 'merge-gate-report-')
  const rows = join(dir, 'rows.tsv')
  write(
    rows,
    'PASS\t41.5\ttypecheck\t\nSKIPPED\t-\tunwired-export ratchet\t\nPASS\t20.0\tfast behavioral suites / quarantine\t\n',
  )
  const fastLog = join(dir, 'fast.log')
  write(
    fastLog,
    'Fast-test summary (19s): 120/120 files passed, 0 failed (900/900 cases passed, 0 unlisted fail, 0 quarantined fail, 0 skipped)\n',
  )
  const line = await exec(
    'node',
    [
      REPORT,
      'line',
      '--rows',
      rows,
      '--total',
      '456',
      '--fast-log',
      fastLog,
      '--fast-log',
      join(dir, 'absent.log'),
    ],
    dir,
    process.env,
  )
  assert.equal(line.status, 0, line.output)
  assert.equal(
    line.output.trim(),
    'GATE_TIMING phases=typecheck:41.5,fast-behavioral-suites-quarantine:20.0 selected=120/456 shards=20000',
  )

  const logs = join(dir, 'merge-logs')
  const summary = (tsc: string, fast: string, wall: number) =>
    `== phase summary\n  PASS     ${tsc}s  typecheck\n  PASS     ${fast}s  fast behavioral suites / quarantine / orphan check\n` +
    `\nworker-gate: PASS (${wall}s)\n`
  write(join(logs, 'merge-batch-1-a-1.log'), summary('75.0', '118.0', 120))
  write(join(logs, 'merge-batch-1-b-2.log'), '[sharded-gate] PASS\n')
  write(join(logs, 'merge-batch-1-b-2.log.shard-1'), summary('70.0', '40.0', 72))
  write(join(logs, 'merge-batch-1-b-2.log.shard-2'), summary('-', '80.0', 82))
  const rep = await exec('node', [REPORT, 'report', '--dir', logs, '--json'], dir, process.env)
  assert.equal(rep.status, 0, rep.output)
  const r = JSON.parse(rep.stdout)
  assert.equal(r.gates, 2)
  assert.equal(r.criticalPath, 'fast behavioral suites / quarantine / orphan check')
  assert.equal(r.shardSkewP50, 2)
  assert.deepEqual([r.wallP50S, r.wallP90S], [82, 120])
})

test('worker-gate --shard k/K --shard-files runs exactly the coordinator-balanced list (no --shard re-partition)', async t => {
  const repo = scratch(t, 'merge-gate-shard-files-')
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'main')
  write(join(repo, '.gitignore'), '/node_modules/\n/.kovo/\n/bin/\n/fast-argv.txt\n')
  mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
  copyFileSync(join(ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
  // --shard sources the role table and --shard-batches the stream helper, both fail-closed.
  copyFileSync(
    join(ROOT, 'scripts/lib/worker-gate-roles.sh'),
    join(repo, 'scripts/lib/worker-gate-roles.sh'),
  )
  copyFileSync(
    join(ROOT, 'scripts/lib/gate-shard-stream.sh'),
    join(repo, 'scripts/lib/gate-shard-stream.sh'),
  )
  // Fast-suite stub: record the selection argv and print the runner's summary line for it.
  write(
    join(repo, 'scripts/run-fast-tests.sh'),
    'echo "$*" >> fast-argv.txt\nn=$(grep -o -- "--file " <<<"$* " | wc -l)\n' +
      'echo "Fast-test summary (0.1s): $n/$n files passed, 0 failed (1/1 cases passed, 0 unlisted fail, 0 quarantined fail, 0 skipped)"\n',
  )
  git('add', '-A')
  git('-c', 'user.name=Gate', '-c', 'user.email=gate@example.com', 'commit', '-qm', 'x')
  write(
    join(repo, 'bin/node'),
    'case "$1" in scripts/check-*) ;; *) exec "$GATE_TEST_NODE" "$@" ;; esac\n',
    0o755,
  )
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: join(repo, '.kovo', 'home'),
    PATH: [join(repo, 'bin'), process.env.PATH].join(delimiter),
    KOVO_TMPDIR: join(repo, '.kovo', 'scratch'),
    KOVO_GATE_SLICED: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_GATE_FIXTURE_REPO: '1',
    GATE_TEST_NODE: process.execPath,
  }
  delete env.NODE_TEST_CONTEXT
  const bad = await exec(
    'bash',
    ['scripts/worker-gate.sh', '--shard-files', 'tests/a.test.ts'],
    repo,
    env,
  )
  assert.equal(bad.status, 2, bad.output)
  assert.match(bad.output, /--shard-files needs --shard/)
  const files = ['tests/a.test.ts', 'tests/b.test.ts']
  const res = await exec(
    'bash',
    ['scripts/worker-gate.sh', '--shard', '2/2', '--shard-files', files.join(',')],
    repo,
    env,
  )
  assert.match(res.output, /worker-gate shard: 2\/2/)
  assert.match(res.output, /FAST_LANE=coordinator-shard \(tests=2; lane in the merge gate log\)/)
  assert.doesNotMatch(res.output, /forced full gate/, 'a shard never forces the full lane itself')
  const argv = readFileSync(join(repo, 'fast-argv.txt'), 'utf8')
  assert.doesNotMatch(argv, /--shard/, 'the shard never re-partitions with the checked-in seed')
  assert.match(argv, /--file tests\/a\.test\.ts --file tests\/b\.test\.ts|--files-from /)
  assert.match(res.output, /Fast-test summary \(0\.1s\): 2\/2 files passed/)

  // Skewed node capacities (27 vs 1.2) over 3 uniform files: the low-capacity shard still gets a file, and the real
  // coordinator command for it passes worker-gate's `--shard-files <csv>` parse (an empty list aborts the shard).
  const skew = balanceShardsByCapacity(
    ['tests/u0.test.ts', 'tests/u1.test.ts', 'tests/u2.test.ts'],
    [27, 1.2],
    new Map(),
  )
  const node = { name: 'n2', host: 'h2', leaseId: 'L2', capacity: 1.2 }
  const shard = {
    node,
    spec: '2/2',
    role: 'shared' as const,
    logPath: '',
    files: skew[1].files,
    token: '0123abcd-2',
  }
  const lane = { priorityLane: 'landing' as const, shardRequest: DEFAULT_SHARD_REQUEST }
  const cmd = shardGateCmd({ gateCmd: 'bash scripts/worker-gate.sh', ...lane }, shard)
  const low = await exec('bash', ['-c', cmd], repo, env)
  assert.equal(low.status, 0, low.output)
  assert.match(low.output, /worker-gate shard: 2\/2/)
  assert.match(low.output, /Fast-test summary \(0\.1s\): 1\/1 files passed/)
  assert.match(
    readFileSync(join(repo, 'fast-argv.txt'), 'utf8').trim().split('\n').at(-1) ?? '',
    /--file tests\/u\d\.test\.ts --files-stream 0123abcd-2$/,
    'the head runs first, then the same run pulls the tail batches of its token',
  )
  const noHead = await exec(
    'bash',
    ['scripts/worker-gate.sh', '--shard', '2/2', '--shard-batches', 'tok-2'],
    repo,
    env,
  )
  assert.equal(noHead.status, 2, noHead.output)
  assert.match(noHead.output, /--shard-batches needs --shard-files/)
  assert.deepEqual(
    skew.map(s => s.files.length),
    [2, 1],
    JSON.stringify(skew),
  )
})

test('capacity LPT never leaves a shard empty when files >= shards, however skewed the capacities', () => {
  const caps = [
    [27, 1.2],
    [100, 1, 1, 1],
    [5, 0.01, 3],
    [1, 1, 1, 1, 1],
  ]
  for (const c of caps) {
    for (let n = c.length; n <= c.length + 6; n++) {
      const files = Array.from({ length: n }, (_, i) => `tests/f${i}.test.ts`)
      const shards = balanceShardsByCapacity(files, c, new Map([['tests/f0.test.ts', 90_000]]))
      assert.ok(
        shards.every(s => s.files.length > 0),
        `caps=${JSON.stringify(c)} n=${n} -> ${JSON.stringify(shards.map(s => s.files.length))}`,
      )
      assert.deepEqual(shards.flatMap(s => s.files).sort(), [...files].sort())
    }
  }
})

/** The production planner: tip-worktree selection, then the K=2 equal-capacity plan of that selection. */
async function planOf(req: ShardedGateRequest) {
  const deps = defaultShardedGateDeps()
  const selection = await deps.selectFiles(req)
  return selection.kind === 'selected' ? deps.planShards(req, [1, 1], selection) : selection
}

test('sharded-gate planner: merge graph selection -> LPT lists by gate timings -> exact cover; protected -> full; docs-only stays 1 node', async t => {
  const { repo, git, put } = graphRepo(t)
  // Runnable-inventory stub (run-fast-tests.sh --check-only --json --shard 1/1): every fast test is runnable.
  const all = ['alpha', 'beta', 'delta', 'eps', 'gamma', 'kernel-parity-pin', 'opaque'].map(
    n => `tests/${n}.test.ts`,
  )
  put('scripts/run-fast-tests.sh', `echo '${JSON.stringify({ ok: true, shardFiles: all })}'\n`)
  git('add', '-A')
  git('commit', '-qm', 'inventory stub')
  git('branch', '-f', 'main', 'HEAD')
  const base = git('rev-parse', 'HEAD')
  put('src/m.ts', 'export const m = 11\n')
  git('commit', '-qam', 'batch')
  const timingsPath = join(repo, '.kovo', 'gate-test-timings.json')
  write(
    timingsPath,
    JSON.stringify({
      version: 1,
      files: { 'tests/opaque.test.ts': 50_000, 'tests/alpha.test.ts': 1_000 },
    }),
  )
  const req = {
    repo,
    baseSha: base,
    tipSha: git('rev-parse', 'HEAD'),
    baseRef: 'main',
    label: 'graph-batch',
    logPath: join(repo, '.kovo', 'gate.log'),
    gateCmd: 'bash scripts/worker-gate.sh',
    timingsPath,
    priorityLane: 'landing' as const,
    shardRequest: DEFAULT_SHARD_REQUEST,
    placeFirst: async () =>
      assert.fail('a shard node was leased at start: shard 1 is never placed'),
  }
  const plan = await planOf(req)
  assert.equal(plan.kind, 'planned', JSON.stringify(plan))
  if (plan.kind !== 'planned') return
  assert.deepEqual([plan.files, plan.total], [3, 7])
  // Dynamic plan: the slowest files (>= 1 per shard) are the static heads, the rest is the pulled tail.
  assert.deepEqual(plan.lists, {
    '1/2': ['tests/opaque.test.ts'],
    '2/2': ['tests/alpha.test.ts'],
  })
  assert.deepEqual(plan.batches, [['tests/kernel-parity-pin.test.ts']])
  assert.equal(
    plan.lane,
    'graph',
    'the merged tree decides the graph lane once; shards run only its subset',
  )
  assert.match(plan.reason, /graph-scoped: 3\/7 fast tests/)

  // A protected (config) path fails closed to the full lane: every runnable fast test is sharded.
  put('tsconfig.json', JSON.stringify({ files: ['source.ts'], compilerOptions: {} }))
  git('add', '-A')
  git('commit', '-qm', 'config')
  const full = await planOf({
    ...req,
    baseSha: git('rev-parse', 'HEAD~1'),
    tipSha: git('rev-parse', 'HEAD'),
  })
  assert.equal(full.kind, 'planned', JSON.stringify(full))
  if (full.kind !== 'planned') return
  assert.deepEqual([full.lane, full.files, full.total], ['full', 7, 7])
  assert.match(full.reason, /touches code\/config path: tsconfig\.json/)
  assert.deepEqual([...Object.values(full.lists), ...full.batches].flat().sort(), all)

  put('docs/notes.md', '# notes\n')
  git('add', '-A')
  git('commit', '-qm', 'docs only')
  const docs = await planOf({
    ...req,
    baseSha: git('rev-parse', 'HEAD~1'),
    tipSha: git('rev-parse', 'HEAD'),
  })
  assert.equal(docs.kind, 'fallback', JSON.stringify(docs))
})
