/**
 * The clean-twin fuzzer's worker pool (`scripts/lib/clean-twin-worker-pool.mts`), structurally (no timing):
 * - world workers read the world tables they are shipped and never compute them: empty shipped baselines leave every
 *   world vacant although the corpus seeds confirm, and a one-mutator shipped applicable set stacks every world at
 *   depth 1 although the seeds admit deeper stacks;
 * - the fuzz lane on the pool is exactly one `fuzzCleanTwins` pass over the same fixtures;
 * - a job that throws rejects with `PoolJobThrew` (a deterministic fault, CLI exit 2) and its worker keeps serving;
 * - shard ranges tile `[0, count)` contiguously;
 * - a world's verdict never depends on the partition: the pool's chunks merge to the one-range in-thread report;
 * - the model check never depends on the partition either: per-seed reports (in-thread or one pool job per seed) merge
 *   to one full `modelCheck` over the same seeds — counts, skipped baselines, counterexamples and unrealized values;
 * - the real CLI (`--no-scenarios --input`, one fuzz job): the job that throws exits 2, the pool starts one worker for
 *   it and `close()` drains it (its `process` `exit` hooks run: a terminated worker leaves the gate unit tracer's exit
 *   handshake unwritten and the unit uncacheable), a drained worker under the gate's leak-detector preload adds no
 *   `node:test` report of its own to the run's output, and a worker that cannot start exits 75 (pmr-2070c21535ae:
 *   the fuzzer's local `POOL_FAULT_EXIT`, pinned equal to the gates' INFRA_FAULT_EXIT); the three CLI runs are
 *   concurrent (each has its own preload / log);
 * - the pre-enqueue suites (`tests/pre-enqueue-clean-twin-fuzz.test.ts`, the 10k-world lane, and its gate-wiring
 *   sibling `-gate.test.ts`) never load the pool or its worker body in their own process (their module-load closure as
 *   the gate's selector scans it, `scanSource`), so they reach the pool only through the spawned CLI; this suite's own
 *   closure reaches both (the control).
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix, resolve } from 'node:path'
import { after, describe, type TestContext, test } from 'node:test'

import {
  loadAllCorpusSeeds,
  MODEL_EVALUATORS,
  modelSeedsOf,
} from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, runFuzzShards } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { type ModelEvaluator, modelCheck } from '../scripts/lib/clean-twin-model-checker.mts'
import { mergeModelReports, runModelShards } from '../scripts/lib/clean-twin-model-shards.mts'
import { fuzzCleanTwins } from '../scripts/lib/clean-twin-mutator.mts'
import {
  runPropertyWorlds,
  runWorldRange,
  worldTables,
} from '../scripts/lib/clean-twin-property-fuzzer.mts'
import {
  createCleanTwinPool,
  PoolJobThrew,
  shardRanges,
} from '../scripts/lib/clean-twin-worker-pool.mts'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { scanSource } from '../scripts/lib/test-impact-graph.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(import.meta.dirname, '..')

const scratch = mkdtempSync(join(tmpdir(), 'kovo-ct-pool-'))
after(() => rmSync(scratch, { recursive: true, force: true }))
const { NODE_TEST_CONTEXT: _parent, ...baseEnv } = process.env
const unsupported = join(scratch, 'unsupported-oracle.json')
writeFileSync(unsupported, JSON.stringify({ oracle: 'not_an_oracle', vulnerable: { input: {} } }))

/** The real CLI over the one `--input` case `unsupported`, with `preload` imported by every thread. */
const cliWithPreload = (
  t: TestContext,
  preload: string,
  env: Readonly<Record<string, string>> = {},
) =>
  spawnAsync(
    t,
    process.execPath,
    [
      '--import',
      preload,
      join('scripts', 'kernel-clean-twin-fuzzer.mts'),
      '--no-scenarios',
      '--input',
      unsupported,
    ],
    { cwd: REPO, env: { ...baseEnv, ...env }, signal: t.signal },
  )

const lifecyclePreload = join(scratch, 'worker-lifecycle.mjs')
const lifecycleLog = join(scratch, 'worker-lifecycle.log')
writeFileSync(lifecycleLog, '')
writeFileSync(
  lifecyclePreload,
  "import { appendFileSync } from 'node:fs'\n" +
    "import { isMainThread } from 'node:worker_threads'\n" +
    'if (!isMainThread) {\n' +
    "  appendFileSync(process.env.POOL_LIFECYCLE, 'start\\n')\n" +
    "  process.once('exit', () => appendFileSync(process.env.POOL_LIFECYCLE, 'exit\\n'))\n" +
    '}\n',
)
const crashPreload = join(scratch, 'worker-crash.mjs')
writeFileSync(
  crashPreload,
  "import { isMainThread } from 'node:worker_threads'\n" +
    "if (!isMainThread) throw new Error('injected worker init fault')\n",
)

const pool = createCleanTwinPool(2)
after(() => pool.close())
const { causal } = loadAllCorpusSeeds()
const tables = worldTables(causal)
const job = { kind: 'worlds', fixtures: causal, seed: 7, from: 0, to: 200 } as const

test('the corpus admits worlds: seeds confirm and admit stacks deeper than one mutator', () => {
  assert.ok(tables.baselines.every(b => b.length > 0))
  assert.ok(tables.applicable.some(a => a.length > 1))
})

test('world workers read the shipped baselines and never compute them', async () => {
  const r = await pool.submit({
    ...job,
    tables: { ...tables, baselines: tables.baselines.map(() => []) },
  })
  assert.deepEqual({ applied: r.applied, vacant: r.vacant }, { applied: 0, vacant: 200 })
})

test('world workers read the shipped applicable sets and never compute them', async () => {
  const one = { ...tables, applicable: tables.applicable.map(a => a.slice(0, 1)) }
  const [full, single] = await Promise.all([
    pool.submit({ ...job, tables }),
    pool.submit({ ...job, tables: one }),
  ])
  assert.ok(full.depths[1]! + full.depths[2]! > 0, 'the real tables stack deeper worlds')
  assert.ok(single.applied > 0)
  assert.deepEqual(single.depths, [single.applied, 0, 0])
})

test('the fuzz lane on the pool is exactly one fuzzCleanTwins pass over the same fixtures', async () => {
  const fixtures = causal.slice(0, 5)
  assert.deepEqual(
    await runFuzzShards(pool, fixtures),
    fuzzCleanTwins(fixtures, evaluateFuzzSubject),
  )
})

test('a job that throws rejects PoolJobThrew and its worker keeps serving', async () => {
  const bad = {
    fixture: 'bad',
    subject: { kind: 'oracle_input', oracle: 'nope', input: {} },
  } as const
  await assert.rejects(pool.submit({ kind: 'fuzz', fixtures: [bad] }), (err: unknown) => {
    assert.ok(err instanceof PoolJobThrew)
    assert.match(err.message, /unsupported oracle-input oracle "nope"/)
    return true
  })
  const r = await pool.submit({ ...job, to: 10, tables })
  assert.equal(r.applied + r.vacant, 10)
})

const modelSeeds = modelSeedsOf(causal)

test('per-seed model reports merge to one full modelCheck: counts, skips, witnesses, unrealized values', () => {
  // `always` confirms every realized mutant (witnesses on every seed); `skipFirst` rejects the first seed's baseline
  // (a skipped seed covers no axis value), so every merged field is exercised non-vacuously.
  const evaluators: ModelEvaluator[] = [
    { name: 'always', evaluate: () => ({ confirmed: true, rejectedBy: null }) },
    {
      name: 'skipFirst',
      evaluate: s =>
        s === modelSeeds[0]!.subject
          ? { confirmed: false, rejectedBy: 'skip_first' }
          : { confirmed: true, rejectedBy: null },
    },
  ]
  const seeds = modelSeeds.slice(0, 3)
  assert.equal(seeds.length, 3)
  const full = modelCheck(seeds, evaluators)
  const [first, ...rest] = seeds.map(s => modelCheck([s], evaluators))
  assert.deepEqual(mergeModelReports([first!, ...rest]), full)
  assert.ok(full.counterexamples.length > 0 && full.skippedBaselines.length > 0)
  assert.ok(full.checked > 0 && full.evaluations > 0)
})

test('the model check on the pool, one job per seed, equals one in-thread modelCheck with the real evaluators', async () => {
  const seeds = modelSeeds.slice(0, 2)
  assert.deepEqual(await runModelShards(pool, seeds), modelCheck(seeds, MODEL_EVALUATORS))
  assert.deepEqual(await runModelShards(pool, []), modelCheck([], MODEL_EVALUATORS))
})

test('shard ranges tile [0, count) contiguously', () => {
  assert.deepEqual(shardRanges(0, 2), [])
  for (const [count, workers] of [
    [67, 8],
    [10_000, 8],
    [3, 2],
  ] as const) {
    const ranges = shardRanges(count, workers)
    assert.equal(ranges[0]?.from, 0)
    assert.equal(ranges.at(-1)?.to, count)
    for (const [i, r] of ranges.entries()) {
      assert.ok(r.to > r.from)
      if (i > 0) assert.equal(r.from, ranges[i - 1]!.to)
    }
  }
})

test('a job that cannot be cloned to a worker rejects PoolJobThrew and leaves the pool serving', async () => {
  const unclonable = { fixture: 'fn', subject: { kind: 'kis', snapshot: () => null } } as const
  await assert.rejects(pool.submit({ kind: 'fuzz', fixtures: [unclonable] }), PoolJobThrew)
  const r = await pool.submit({ ...job, to: 10, tables })
  assert.equal(r.applied + r.vacant, 10)
})

test("a world's verdict never depends on the partition: pool chunks merge to the one-range report, 0 FP", async () => {
  const report = await runPropertyWorlds(pool, causal, { worlds: 240, seed: 42 })
  const { worlds, seed, workers, ...merged } = report
  assert.deepEqual({ worlds, seed, workers }, { worlds: 240, seed: 42, workers: 2 })
  assert.deepEqual(merged, runWorldRange({ ...job, tables, seed: 42, to: 240 }))
  assert.equal(merged.applied + merged.vacant, 240)
  assert.ok(
    merged.depths.every(n => n > 0),
    `every stack depth 1..3 realized: ${merged.depths.join(',')}`,
  )
  assert.deepEqual(merged.counterexamples, [])
})

// The three CLI runs (each with its own preload / log) run concurrently with each other.
describe('the real CLI', { concurrency: true }, () => {
  test('one fuzz job that throws: the CLI exits 2, starts one worker and drains it (its exit hooks run)', async t => {
    const r = await cliWithPreload(t, lifecyclePreload, { POOL_LIFECYCLE: lifecycleLog })
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /fuzz: unsupported oracle-input oracle "not_an_oracle"/)
    assert.deepEqual(readFileSync(lifecycleLog, 'utf8').split('\n').filter(Boolean), [
      'start',
      'exit',
    ])
  })

  test("under the gate's leak-detector preload a drained worker prints no node:test report of its own", async t => {
    // Every thread loading the preload starts a `node:test` root (its `after` hook); the CLI's main thread reports once.
    const r = await cliWithPreload(t, join(REPO, 'scripts', 'lib', 'leak-detector-preload.ts'), {
      KOVO_LEAK_DETECT: 'enforce',
    })
    assert.equal(r.status, 2, r.stderr)
    assert.equal(r.stdout.match(/\btests 0\b/g)?.length, 1, r.stdout)
  })

  test('a pool worker that cannot start exits the real CLI 75 (inconclusive), never 2', async t => {
    const r = await cliWithPreload(t, crashPreload)
    assert.equal(r.status, INFRA_FAULT_EXIT, r.stderr)
    assert.match(r.stderr, /fuzz: injected worker init fault/)
  })
})

const POOL_MODULES = [
  'scripts/lib/clean-twin-worker-pool.mts',
  'scripts/lib/clean-twin-property-worker.mts',
]
const CODE_RE = /\.(?:[mc]?ts|[mc]?js|tsx)$/
const isFile = (rel: string): boolean =>
  existsSync(resolve(REPO, rel)) && statSync(resolve(REPO, rel)).isFile()

/**
 * Every repo module `root` loads: relative static / literal dynamic imports, and a non-test module's relative code-file
 * path literals (its `new URL(..., import.meta.url)` Worker entries). A test's path literals are spawn / read arguments.
 */
function moduleClosure(root: string): Set<string> {
  const seen = new Set([root])
  for (const file of seen) {
    const testSide = file.startsWith('tests/')
    const src = readFileSync(resolve(REPO, file), 'latin1')
    for (const dep of scanSource(src, testSide).deps) {
      if (!dep.spec.startsWith('.') || (dep.kind === 'path' && testSide)) continue
      const target = posix.normalize(posix.join(posix.dirname(file), dep.spec))
      if (CODE_RE.test(target) && isFile(target)) seen.add(target)
    }
  }
  return seen
}

test('the pre-enqueue clean-twin fuzz suites never load the pool or its worker body; this suite does', () => {
  const gate = moduleClosure('tests/pre-enqueue-clean-twin-fuzz-gate.test.ts')
  assert.ok(gate.has('scripts/lib/pre-enqueue-clean-twin-fuzz.mts'), [...gate].join('\n'))
  const worlds = moduleClosure('tests/pre-enqueue-clean-twin-fuzz.test.ts')
  assert.ok(worlds.has('scripts/lib/clean-twin-corpus-seeds.mts'), [...worlds].join('\n'))
  for (const closure of [gate, worlds])
    assert.deepEqual(
      POOL_MODULES.filter(m => closure.has(m)),
      [],
    )
  const own = moduleClosure('tests/clean-twin-worker-pool.test.ts')
  assert.deepEqual(
    POOL_MODULES.filter(m => own.has(m)),
    POOL_MODULES,
  )
})
