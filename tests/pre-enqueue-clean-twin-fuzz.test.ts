/**
 * The gates' one full clean-twin fuzz: the real `scripts/kernel-clean-twin-fuzzer.mts` CLI end to end over this checkout
 * (cwd = the repo, so the selector's edge is exactly the fuzzer's own import closure plus the corpus it reads):
 * - the real `--fast --polarity both` run exits 0 at the gate's seed: 0 FP over the whole corpus, every BMC family
 *   realized, the persisted replay clean, and the benign-noise lane neither confirms a clean twin nor loses a true
 *   positive its baseline records as surviving. `--polarity both` only adds the noise lane to what `--fast` runs, and
 *   `--fast` is the gate's lane (`clean-twin-fuzz-grader.mts`, pinned) minus its `--allow-sealed-known-live`, so a change
 *   to that invocation selects this suite too;
 * - one corpus walk (`loadAllCorpusSeeds`) yields every seed lane non-empty, and the small corpus keeps a seed of each.
 * The suites that prove wiring run the fuzzer over a small corpus (`tests/helpers/clean-twin-small-corpus.ts`) and rely
 * on this run for the kernel: the gate's base-pinned wiring (`PRE_ENQUEUE_CLEAN_TWIN_FUZZ`, the R3-05 closed loop, a real
 * base-pinned run) is `tests/pre-enqueue-clean-twin-fuzz-gate.test.ts`, the twin-cell scenario lane is
 * `tests/kernel-clean-twin-fuzzer.test.ts`. The worker pool itself (in process and through the CLI, and the guard that
 * this file never loads it) is `tests/clean-twin-worker-pool.test.ts`. This file spawns no git and lists no unresolved
 * directory, so only a diff to what the fuzzer reads selects its run.
 */
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { BMC_FAMILY_IDS } from '../scripts/lib/clean-twin-bmc.mts'
import { CORPUS_REL, loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { cleanTwinFuzzGrader } from '../scripts/lib/clean-twin-fuzz-grader.mts'
import { SMALL_CORPUS } from './helpers/clean-twin-small-corpus.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(import.meta.dirname, '..')
const { NODE_TEST_CONTEXT: _parent, ...baseEnv } = process.env

/** What every `--fast` run of the gates shares; `--polarity both` adds the benign-noise lane to it. */
const FAST_LANE = [join('scripts', 'kernel-clean-twin-fuzzer.mts'), '--fast'] as const

// First and alone: no other test of this file runs (or blocks this event loop) while the real CLI runs, so its wall
// clock measures the fuzzer, not this file's own contention.
test('the real --fast CLI exits 0 in both polarities: 0 FP, every BMC family run, no cell unrealized', async t => {
  const started = performance.now()
  const r = await spawnAsync(t, process.execPath, [...FAST_LANE, '--polarity', 'both'], {
    cwd: REPO,
    env: baseEnv,
    signal: t.signal,
  })
  checkPerfBudget({
    file: import.meta.filename,
    name: 'clean-twin-fuzz-both-polarities',
    ms: performance.now() - started,
    budgetMs: 15_000,
  })
  assert.equal(r.status, 0, r.stderr)
  assert.match(
    r.stdout,
    new RegExp(`OK fixtures=\\d+ applied=\\d+ .*fp=0 .*bmc_families=${BMC_FAMILY_IDS.length} `),
  )
  assert.match(r.stdout, / bmc_unrealized=0 /)
  const count = (key: string) => Number(new RegExp(` ${key}=(\\d+)`).exec(r.stdout)?.[1])
  for (const key of ['persisted_capsules', 'persisted_mutants', 'noise_decoys'])
    assert.ok(count(key) > 0, key)
  assert.deepEqual(
    ['fp', 'noise_fp', 'persisted_known_drift', 'noise_regressions', 'noise_unbaselined'].map(
      count,
    ),
    [0, 0, 0, 0, 0],
  )
})

// The run above stays strict: only the base-pinned gate tolerates a known-live pin the candidate sealed.
test("the run above covers the pre-enqueue gate's fuzzer lane, minus --allow-sealed-known-live", () => {
  const lane = cleanTwinFuzzGrader('0'.repeat(40))
  assert.deepEqual([lane.entry, ...lane.args], [...FAST_LANE, '--allow-sealed-known-live'])
})

test('one corpus walk yields every seed lane non-empty', () => {
  const small = new Set<string>(SMALL_CORPUS.map(name => `${CORPUS_REL}/${name}`))
  type Seeds = readonly { readonly fixture: string }[]
  for (const [lane, seeds] of Object.entries<Seeds>({ ...loadAllCorpusSeeds() })) {
    assert.ok(seeds.length > 0, lane)
    const kept = seeds.some(s => small.has(s.fixture.slice(0, s.fixture.indexOf('#'))))
    assert.ok(kept, `${lane}: no seed in SMALL_CORPUS (tests/helpers/clean-twin-small-corpus.ts)`)
  }
})
