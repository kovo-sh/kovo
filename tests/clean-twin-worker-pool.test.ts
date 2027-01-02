/**
 * The clean-twin fuzzer's worker pool (`scripts/lib/clean-twin-worker-pool.mts`), structurally (no timing). Every
 * "pool equals in-thread" case computes its lane twice, so it runs on the smallest recorded subjects: the equality is
 * about the partition, and the fuzzers' own suites judge the whole corpus. The pool's threads work while this one does.
 * - the fuzz lane on the pool is exactly one `fuzzCleanTwins` pass over the same fixtures;
 * - a job that throws rejects with `PoolJobThrew` (a deterministic fault, CLI exit 2) and its worker keeps serving;
 * - the TP-invariance run split by side on the pool is exactly one in-thread `runFuzz`;
 * - shard ranges tile `[0, count)` contiguously;
 * - the Tier-B axiom check never depends on the partition: one pool job per seed merges to one in-thread `tierBCheck`;
 * - the real CLI (`--no-scenarios --input`, one fuzz job): the job that throws exits 2, the pool starts one worker for
 *   it and `close()` drains it (its `process` `exit` hooks run: a terminated worker leaves the gate unit tracer's exit
 *   handshake unwritten and the unit uncacheable), a drained worker under the gate's leak-detector preload adds no
 *   `node:test` report of its own to the run's output, and a worker that cannot start exits 75 (pmr-2070c21535ae:
 *   the fuzzer's local `POOL_FAULT_EXIT`, pinned equal to the gates' INFRA_FAULT_EXIT); the three CLI runs are
 *   concurrent (each has its own preload / log);
 * - the pre-enqueue suites (`tests/pre-enqueue-clean-twin-fuzz.test.ts`, the gate's real lane, and its gate-wiring
 *   sibling `-gate.test.ts`) never load the pool or its worker body in their own process (their module-load closure as
 *   the gate's selector scans it, `scanSource`), so they reach the pool only through the spawned CLI; this suite's own
 *   closure reaches both (the control);
 * - a pool worker's own closure holds the KIS reader but never a live round producer.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix, resolve } from 'node:path'
import { after, describe, type TestContext, test } from 'node:test'

import {
  IN_MEMORY_EVALUATORS,
  MODEL_EVALUATORS,
  modelSeedsOf,
} from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, runFuzzShards } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { fuzzCleanTwins } from '../scripts/lib/clean-twin-mutator.mts'
import { runTierBShards, tierBCheck } from '../scripts/lib/clean-twin-tierb-axioms.mts'
import {
  createCleanTwinPool,
  PoolJobThrew,
  shardRanges,
} from '../scripts/lib/clean-twin-worker-pool.mts'
import { GATE_SEED } from '../scripts/lib/tp-invariance-baseline.mts'
import {
  discoverFixtures,
  type FuzzRun,
  kernelEvaluate,
  runFuzz,
  runFuzzOnPool,
} from '../scripts/lib/tp-invariance-engine.mts'
import { INFRA_FAULT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { scanSource } from '../scripts/lib/test-impact-graph.ts'
import { recordedSeed } from './helpers/clean-twin-small-corpus.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { corpusCase } from './helpers/tp-invariance-checkout.ts'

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
/** The five smallest relational causal seeds of the corpus, then the smallest whose proof shape is another Tier-B seed. */
const causal = [
  'fn6-k5-causal-effects-spine-fp.json#c26-created-record-tp',
  'r305-cc-r3-k4-read-owner-grantee-0219dcce916b-fp.json#sealer-sensitive-disclosure-tp',
  'r305-cc-r3-k4-read-owner-victim-field-update-fp.json#sealer-sensitive-disclosure-tp',
  'r305-p3-w0-causal-request-sealer-fp.json#sealer-sensitive-disclosure-tp',
  'r305-created-record-addressee-83b8502479cf-fp.json#message-to-somebody-else-tp',
  'r305-gap4a-count-dose-control-after-probe-fp.json#gap4a-count-dose-role-denial-control-first-tp',
].map(pin => recordedSeed(`tests/parity/corpus/${pin}`))
const SAMPLED = { kind: 'sampled', seed: 1 } as const
/** The fixtures of a one-fixture fuzz job: 1 while the pool still serves. */
const servesOne = async (): Promise<number> =>
  (await pool.submit({ kind: 'fuzz', fixtures: causal.slice(0, 1), persisted: SAMPLED })).fuzz
    .fixtures

test('the fuzz lane on the pool is exactly one fuzzCleanTwins pass over the same fixtures', async () => {
  // Subject 0 twice more (once as a copy), apart: a repeated subject is judged once, reported under each fixture.
  const [first, ...rest] = causal.slice(0, 5)
  assert.ok(first)
  const again = { fixture: 'again', subject: first.subject }
  const copy = { fixture: 'copy', subject: structuredClone(first.subject) }
  const fixtures = [first, again, ...rest, copy]
  const pooled = runFuzzShards(pool, fixtures, SAMPLED)
  const whole = fuzzCleanTwins(fixtures, evaluateFuzzSubject)
  assert.deepEqual((await pooled).fuzz, whole)
  // A baseline that does not confirm keeps its own name under both fixtures too.
  const refused = { kind: 'kis', snapshot: { facts: [], claims: {} } } as const
  const misses = [
    { fixture: 'miss-1', subject: refused },
    { fixture: 'miss-2', subject: refused },
  ]
  const { fuzz: report } = await runFuzzShards(pool, misses, SAMPLED)
  assert.deepEqual(report, fuzzCleanTwins(misses, evaluateFuzzSubject))
  assert.deepEqual(
    report.skippedBaselines.map(b => b.fixture),
    ['miss-1', 'miss-2'],
  )
})

test('a job that throws rejects PoolJobThrew and its worker keeps serving', async () => {
  const bad = {
    fixture: 'bad',
    subject: { kind: 'oracle_input', oracle: 'nope', input: {} },
  } as const
  await assert.rejects(
    pool.submit({ kind: 'fuzz', fixtures: [bad], persisted: SAMPLED }),
    (err: unknown) => {
      assert.ok(err instanceof PoolJobThrew)
      assert.match(err.message, /unsupported oracle-input oracle "nope"/)
      return true
    },
  )
  assert.equal(await servesOne(), 1)
})

test('the Tier-B check on the pool, one job per seed, equals one in-thread tierBCheck over the same seeds', async () => {
  const seeds = [causal[0]!, causal.at(-1)!].flatMap(s => modelSeedsOf([s]))
  const pooled = runTierBShards(pool, seeds, 'sampled')
  const whole = tierBCheck(seeds, IN_MEMORY_EVALUATORS)
  const report = await pooled
  assert.deepEqual(report, whole)
  assert.ok(report.seeds === 2 && report.checked > 0)
  assert.deepEqual(report.unrealizedAxioms, [])
  // A full plan also judges the stored bytes.
  const pooledFull = runTierBShards(pool, seeds.slice(0, 1), 'full')
  const wholeFull = tierBCheck(seeds.slice(0, 1), MODEL_EVALUATORS)
  assert.deepEqual(await pooledFull, wholeFull)
  assert.deepEqual(await runTierBShards(pool, [], 'full'), tierBCheck([], MODEL_EVALUATORS))
})

test('the TP-invariance run on the pool, one job per side, equals one in-thread runFuzz over the same fixtures', async () => {
  // Two fixtures a side; a clean twin is a fixture only beside a true positive of its archetype.
  const cases = [
    'abn-missing-auth-prg-formatted-email-mint-tp',
    'account-alias-sibling-session-tp',
    'abn-r5-rule8-anon-session-mirror-ad61a249de17-fp',
    'abn-w1-missing-auth-prg-pending-signup-new-cookie-served-fp',
    'r305-abn-r7-wire-csrf-binding-tp',
  ].map(corpusCase)
  const fixtures = discoverFixtures(cases).slice(0, 4)
  const opts = { combos: true, exhaustive: false, seed: GATE_SEED }
  const pooling = runFuzzOnPool(pool, fixtures, opts)
  const whole = runFuzz(fixtures, kernelEvaluate, opts)
  const pooled = await pooling
  /** The run with its rows in one fixed order: the pool lists one side after the other. */
  const ordered = (run: FuzzRun) => ({
    ...run,
    cells: run.cells.toSorted((a, b) => (a.cell < b.cell ? -1 : 1)),
    inapplicablePairs: run.inapplicablePairs.toSorted(),
  })
  assert.deepEqual(ordered(pooled), ordered(whole))
  assert.ok(whole.inapplicablePairs.length > 0 && whole.cells.some(c => c.side === 'fp'))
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
  await assert.rejects(
    pool.submit({ kind: 'fuzz', fixtures: [unclonable], persisted: SAMPLED }),
    PoolJobThrew,
  )
  await assert.rejects(runFuzzShards(pool, [unclonable], SAMPLED), PoolJobThrew)
  assert.equal(await servesOne(), 1)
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
  const lane = moduleClosure('tests/pre-enqueue-clean-twin-fuzz.test.ts')
  assert.ok(lane.has('scripts/lib/clean-twin-corpus-seeds.mts'), [...lane].join('\n'))
  for (const closure of [gate, lane])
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

test('a replay worker loads the KIS reader without a live round producer (each brings the prove host: 470+ modules)', () => {
  const worker = moduleClosure('scripts/lib/clean-twin-property-worker.mts')
  const producers = ['src/server/verify/coding-prove/prove-causal-temporal-producer.ts']
  assert.ok(worker.has('src/server/verify/replay/kernel-input-snapshot.ts'))
  assert.ok(worker.has('src/server/verify/coding-prove/binding-ledger-canonical.ts'))
  assert.ok(worker.has('src/server/verify/coding-prove/temporal-revocation-scope.ts'))
  for (const producer of producers) {
    assert.ok(isFile(producer), producer)
    assert.equal(worker.has(producer), false, `${producer} is back in every replay worker's graph`)
  }
})
