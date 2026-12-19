/**
 * Sharded-gate CPU efficiency: build consumers (worker-gate `test_needs_build`) pin to shard 1 so shards 2..K skip
 * the vite prebuild (KOVO_GATE_SKIP_PREBUILD=1), auto fast-test jobs are a live ceiling the unit pool re-sizes from
 * free cores (explicit jobs stay fixed), and
 * root-level temp-dir cleanup hooks batch while true process-global mutation stays isolated.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  defaultShardedGateDeps,
  shardGateCmd,
  type GateSelection,
  type Shard,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const WORKER_GATE = join(ROOT, 'scripts', 'worker-gate.sh')
const RUN_FAST_TESTS = join(ROOT, 'scripts', 'run-fast-tests.sh')
type Classified = { mode: 'batch' | 'isolated'; reason: string; envProfile: string }
const B = (await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'fast-test-batches.mjs')).href
)) as {
  classifyFastTestFile(input: { file: string; source: string }): Classified
}

function tempDir(t: TestContext, tag: string): string {
  const dir = mkdtempSync(join(tmpdir(), `kovo-${tag}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Env without the host's job / gate identity knobs (a merge gate running this suite must not leak into it). */
function cleanEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, ...extra }
  for (const k of [
    'KOVO_FAST_TEST_JOBS',
    'KOVO_FAST_TEST_JOBS_AUTO',
    'KOVO_TEST_CONCURRENCY',
    'KOVO_GATE_HOST_ID',
    'KOVO_GATE_SKIP_PREBUILD',
  ])
    if (!(k in extra)) delete env[k]
  return env
}

/** Fixture git repo carrying the real worker-gate.sh, one UI suite, one build/-reading suite and two pure suites. */
function gateRepo(t: TestContext): string {
  const repo = tempDir(t, 'prebuild-gate')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(join(repo, 'tests', 'ui'), { recursive: true })
  copyFileSync(WORKER_GATE, join(repo, 'scripts', 'worker-gate.sh'))
  mkdirSync(join(repo, 'scripts', 'lib'), { recursive: true })
  copyFileSync(
    join(ROOT, 'scripts', 'lib', 'worker-gate-roles.sh'),
    join(repo, 'scripts', 'lib', 'worker-gate-roles.sh'),
  )
  writeFileSync(join(repo, 'tests', 'ui', 'panel.test.ts'), "test('ui', () => {})\n")
  writeFileSync(join(repo, 'tests', 'bundle.test.ts'), "const p = 'build/server/server.js'\n")
  writeFileSync(join(repo, 'tests', 'pure-a.test.ts'), "test('a', () => {})\n")
  writeFileSync(join(repo, 'tests', 'pure-b.test.ts'), "test('b', () => {})\n")
  assert.equal(spawnSync('git', ['init', '-q'], { cwd: repo }).status, 0)
  return repo
}

const gate = (repo: string, args: string[], env: Record<string, string>, input = '') =>
  spawnSync('bash', [join(repo, 'scripts', 'worker-gate.sh'), ...args], {
    cwd: repo,
    env: cleanEnv({ KOVO_GATE_SLICED: '1', ...env }),
    input,
    encoding: 'utf8',
    timeout: 4_000,
  })

test('worker-gate --print-build-consumers: the one test_needs_build predicate classifies a stdin list', t => {
  const repo = gateRepo(t)
  const list = [
    'tests/pure-a.test.ts',
    'tests/ui/panel.test.ts',
    'tests/bundle.test.ts',
    '',
    'tests/pure-b.test.ts',
  ]
  const r = gate(repo, ['--print-build-consumers'], {}, list.join('\n') + '\n')
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(r.stdout.split('\n').filter(Boolean), [
    'tests/ui/panel.test.ts',
    'tests/bundle.test.ts',
  ])
})

test('worker-gate KOVO_GATE_SKIP_PREBUILD=1 fails closed on shard 1 and on a shard 2..K head with a build consumer', t => {
  const repo = gateRepo(t)
  const skip = { KOVO_GATE_SKIP_PREBUILD: '1' }
  const first = gate(repo, ['--shard', '1/2', '--shard-files', 'tests/pure-a.test.ts'], skip)
  assert.equal(first.status, 2, first.stdout + first.stderr)
  assert.match(first.stderr, /KOVO_GATE_SKIP_PREBUILD=1 needs --shard <k>\/<n> with k > 1/)
  const head = 'tests/pure-a.test.ts,tests/ui/panel.test.ts'
  const second = gate(repo, ['--shard', '2/2', '--shard-files', head], skip)
  assert.equal(second.status, 2, second.stdout + second.stderr)
  assert.match(second.stderr, /build consumer tests\/ui\/panel\.test\.ts is in shard 2\/2's head/)
})

test('planShards pins every build consumer to shard 1 head; shards 2..K get KOVO_GATE_SKIP_PREBUILD=1', async t => {
  const dir = tempDir(t, 'prebuild-plan')
  const timingsPath = join(dir, 'gate-test-timings.json')
  const spread = Array.from(
    { length: 12 },
    (_, i) => `tests/p${String.fromCharCode(97 + i)}.test.ts`,
  )
  const consumers = ['tests/ui/panel.test.ts', 'tests/bundle.test.ts']
  const files = [...spread.slice(0, 5), consumers[0], ...spread.slice(5), consumers[1]]
  writeFileSync(
    timingsPath,
    JSON.stringify({ version: 1, files: Object.fromEntries(files.map(f => [f, 100])) }),
  )
  const req: ShardedGateRequest = {
    repo: dir,
    baseSha: 'a'.repeat(40),
    tipSha: 'b'.repeat(40),
    baseRef: 'main',
    label: 'prebuild',
    logPath: join(dir, 'gate.log'),
    gateCmd: 'bash scripts/worker-gate.sh',
    timingsPath,
    priorityLane: 'landing',
    shardRequest: DEFAULT_SHARD_REQUEST,
    placeFirst: async () => assert.fail('planning never places'),
  }
  const selection: GateSelection = {
    kind: 'selected',
    lane: 'full',
    reason: 'touches code/config path',
    files,
    total: files.length,
    buildConsumers: consumers,
  }
  const plan = await defaultShardedGateDeps().planShards(req, [1, 1, 1], selection)
  assert.equal(plan.kind, 'planned', JSON.stringify(plan))
  if (plan.kind !== 'planned') return
  assert.deepEqual(plan.lists['1/3'].slice(0, 2), consumers, 'consumers lead shard 1 head')
  const elsewhere = [...plan.lists['2/3'], ...plan.lists['3/3'], ...plan.batches.flat()]
  assert.ok(!elsewhere.some(f => consumers.includes(f)), JSON.stringify(elsewhere))
  const covered = [...Object.values(plan.lists).flat(), ...plan.batches.flat()].sort()
  assert.deepEqual(covered, [...files].sort(), 'exact cover')
  // Too few non-build files to give every shard a head: the single-node gate runs instead.
  const tight = await defaultShardedGateDeps().planShards(req, [1, 1, 1], {
    ...selection,
    files: [...spread.slice(0, 2), ...consumers],
  })
  assert.equal(tight.kind, 'fallback')

  const node = { name: 'n', host: 'h', leaseId: 'L', capacity: 1 }
  const cmdOf = (spec: string) => {
    const shard: Shard = {
      node,
      spec,
      role: 'shared',
      logPath: '',
      files: ['tests/pa.test.ts'],
      token: 'tok-1',
    }
    return shardGateCmd(req, shard)
  }
  assert.match(cmdOf('1/3'), /^KOVO_GATE_SHARD_CHILD=1 KOVO_GATE_SHARD_NODES=0 bash /)
  for (const spec of ['2/3', '3/3', '10/12'])
    assert.match(
      cmdOf(spec),
      /^KOVO_GATE_SKIP_PREBUILD=1 KOVO_GATE_SHARD_CHILD=1 KOVO_GATE_SHARD_NODES=0 bash /,
    )
})

test('run-fast-tests auto jobs are a live ceiling (re-sized per unit start); explicit jobs stay fixed budgets', t => {
  const cache = tempDir(t, 'live-jobs')
  const jobs = (env: Record<string, string>, args: string[] = []) => {
    const r = spawnSync('bash', [RUN_FAST_TESTS, '--print-jobs', ...args], {
      cwd: ROOT,
      env: cleanEnv({ KOVO_CACHE_DIR: cache, ...env }),
      encoding: 'utf8',
      timeout: 4_000,
    })
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout) as { jobs: number; live: boolean; note: string }
  }
  // No start-time split or clamp: the plan is the ceiling and runUnitPool re-sizes from free cores before each start.
  assert.deepEqual(jobs({ KOVO_FAST_TEST_JOBS: '22', KOVO_FAST_TEST_JOBS_AUTO: '1' }), {
    jobs: 22,
    live: true,
    note: 'live: <= 22, re-sized from free cores before every unit start',
  })
  assert.equal(jobs({}).live, true, 'the adaptive default is auto-sized')
  for (const [env, args] of [
    [{ KOVO_FAST_TEST_JOBS: '22' }, []],
    [{ KOVO_TEST_CONCURRENCY: '7' }, []],
    [{}, ['--jobs', '5']],
  ] as const) {
    const plan = jobs(env, [...args])
    assert.deepEqual([plan.live, plan.note], [false, 'fixed (explicit jobs)'], JSON.stringify(env))
  }
  assert.equal(
    jobs({ KOVO_FAST_TEST_JOBS: '22' }).jobs,
    22,
    'operator-set KOVO_FAST_TEST_JOBS stays unscaled',
  )
})

test('batch classifier: root temp-dir cleanups batch; chdir, un-restored env writes and global patches stay isolated', () => {
  const hook = ['af', 'ter'].join('')
  const penv = ['process', 'env'].join('.')
  const chdir = ['process', 'chdir'].join('.')
  const gt = ['global', 'This'].join('')
  const rm = '{ recursive: true, force: true }'
  const src = (...lines: string[]) =>
    [
      "import { test } from 'node:test'",
      "import { rmSync } from 'node:fs'",
      ...lines,
      "test('x', () => {})",
      '',
    ].join('\n')
  const classify = (source: string) =>
    B.classifyFastTestFile({ file: 'tests/pure.test.ts', source })
  for (const line of [
    `${hook}(() => rmSync(dir, ${rm}))`,
    `${hook}(() => roots.forEach(d => rmSync(d, ${rm})))`,
  ])
    assert.deepEqual(classify(src(line)), { mode: 'batch', reason: 'pure', envProfile: '' }, line)
  const isolated: Array<[string, string]> = [
    [`${hook}(() => cleanup())`, 'global:root-hook'],
    [`${hook}(() => rmSync(process.cwd(), ${rm}))`, 'global:root-hook'],
    [`${hook}(() => rmSync(dir, ${rm}))\nbefore(() => {})`, 'global:root-hook'],
    [`${hook}(() => rmSync(dir, ${rm}))\n${chdir}(dir)`, 'global:process.chdir'],
    [`test('w', () => { ${penv}.KOVO_X = 'y' })`, 'global:process.env-assign'],
    [`${gt}.fetch = async () => new Response()`, 'global:globalThis-assign'],
  ]
  for (const [line, reason] of isolated) assert.equal(classify(src(line)).reason, reason, line)
  // This suite itself stays batchable (its fixture sources are assembled, never literal).
  const self = readFileSync(fileURLToPath(import.meta.url), 'utf8')
  assert.equal(
    B.classifyFastTestFile({
      file: 'tests/sharded-gate-prebuild-and-batching.test.ts',
      source: self,
    }).mode,
    'batch',
  )
})
