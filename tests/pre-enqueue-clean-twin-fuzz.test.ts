/**
 * The seeded clean-twin property fuzzer, the real `scripts/kernel-clean-twin-fuzzer.mts` CLI end to end over this
 * checkout (cwd = the repo, so the selector's edge is exactly the fuzzer's own import closure plus the corpus it reads):
 * - the real `--fast --worlds 10000` run exits 0 (0 FP) with `property_worlds=10000`; it is the pre-enqueue gate's
 *   exact lane (`clean-twin-fuzz-grader.mts`, pinned), so a change to that invocation selects this suite too;
 * - single-pass corpus load: `loadAllCorpusSeeds` is exactly the two historical lanes (`corpusCausalSeeds`,
 *   `corpusLifecycleSeeds`) from one walk;
 * - bad `--worlds` / `--seed` values exit 2.
 * The worker pool itself (in process and through the CLI, and the guard that this file never loads it) is
 * `tests/clean-twin-worker-pool.test.ts`; the gate's base-pinned wiring (`PRE_ENQUEUE_CLEAN_TWIN_FUZZ`, the R3-05
 * mutator closed loop, a real base-pinned run) is `tests/pre-enqueue-clean-twin-fuzz-gate.test.ts`. This file spawns no
 * git and lists no unresolved directory, so only a diff to what the fuzzer reads selects its 10k run.
 */
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import {
  corpusCausalSeeds,
  corpusLifecycleSeeds,
  loadAllCorpusSeeds,
} from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { cleanTwinFuzzGrader, GATE_WORLDS } from '../scripts/lib/clean-twin-fuzz-grader.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(import.meta.dirname, '..')
const { NODE_TEST_CONTEXT: _parent, ...baseEnv } = process.env

// First and alone: no other test of this file runs (or blocks this event loop) while the real CLI runs, so its wall
// clock measures the fuzzer, not this file's own contention.
test('the real --fast --worlds 10000 CLI exits 0 with the preserved summary + property_worlds', async t => {
  const started = performance.now()
  const r = await spawnAsync(
    t,
    process.execPath,
    [join('scripts', 'kernel-clean-twin-fuzzer.mts'), '--fast', '--worlds', '10000'],
    { cwd: REPO, env: baseEnv, signal: t.signal },
  )
  const ms = performance.now() - started
  checkPerfBudget({
    file: import.meta.filename,
    name: 'clean-twin-fuzzer-10k-worlds',
    ms,
    budgetMs: 4500,
  })
  assert.equal(r.status, 0, r.stderr)
  assert.match(
    r.stdout,
    /OK fixtures=\d+ applied=\d+ skipped=\d+ fp=0 .*lifecycle_checked=\d+ property_worlds=10000 elapsedMs=\d+/,
  )
})

test("the 10k run above is the pre-enqueue gate's exact fuzzer lane", () => {
  const lane = cleanTwinFuzzGrader('0'.repeat(40), GATE_WORLDS)
  assert.deepEqual(
    [lane.entry, ...lane.args],
    [join('scripts', 'kernel-clean-twin-fuzzer.mts'), '--fast', '--worlds', '10000'],
  )
})

test('single-pass corpus load is exactly the causal and lifecycle seed lanes', () => {
  const all = loadAllCorpusSeeds()
  assert.ok(all.causal.length > 0 && all.lifecycle.length > 0)
  assert.deepEqual(all.causal, corpusCausalSeeds())
  const ids = (xs: readonly { seed: string; evaluator: { name: string } }[]) =>
    xs.map(x => `${x.seed}@${x.evaluator.name}`)
  assert.deepEqual(ids(all.lifecycle), ids(corpusLifecycleSeeds()))
})

test('bad --worlds / --seed values exit 2', async t => {
  const cases = [
    ['--worlds', 'x'],
    ['--worlds', '-1'],
    ['--seed', String(2 ** 32)],
  ]
  // Independent processes: spawned together, so the three import-graph loads overlap instead of running in turn.
  const runs = await Promise.all(
    cases.map(args =>
      spawnAsync(
        t,
        process.execPath,
        [join('scripts', 'kernel-clean-twin-fuzzer.mts'), '--fast', ...args],
        {
          cwd: REPO,
          env: baseEnv,
          signal: t.signal,
        },
      ),
    ),
  )
  for (const [i, r] of runs.entries()) {
    assert.equal(r.status, 2, `${cases[i]!.join(' ')}: ${r.stderr}`)
    assert.match(r.stderr, /needs an integer/)
  }
})
