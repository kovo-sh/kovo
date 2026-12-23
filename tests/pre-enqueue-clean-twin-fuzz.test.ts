/**
 * The pre-enqueue gate's clean-twin fuzzer lane, the real `scripts/kernel-clean-twin-fuzzer.mts` CLI end to end over this
 * checkout (cwd = the repo, so the selector's edge is exactly the fuzzer's own import closure plus the corpus it reads):
 * - the real `--fast` run exits 0 (0 FP) with every BMC family realized; it is the gate's lane
 *   (`clean-twin-fuzz-grader.mts`, pinned) minus its `--allow-sealed-known-live`, so a change to that invocation selects this suite too;
 * - one corpus walk (`loadAllCorpusSeeds`) yields every seed lane non-empty.
 * The worker pool itself (in process and through the CLI, and the guard that this file never loads it) is
 * `tests/clean-twin-worker-pool.test.ts`; the gate's base-pinned wiring (`PRE_ENQUEUE_CLEAN_TWIN_FUZZ`, the R3-05
 * closed loop, a real base-pinned run) is `tests/pre-enqueue-clean-twin-fuzz-gate.test.ts`. This file spawns no git and
 * lists no unresolved directory, so only a diff to what the fuzzer reads selects its run.
 */
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { BMC_FAMILY_IDS } from '../scripts/lib/clean-twin-bmc.mts'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { cleanTwinFuzzGrader } from '../scripts/lib/clean-twin-fuzz-grader.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(import.meta.dirname, '..')
const { NODE_TEST_CONTEXT: _parent, ...baseEnv } = process.env

// First and alone: no other test of this file runs (or blocks this event loop) while the real CLI runs, so its wall
// clock measures the fuzzer, not this file's own contention.
test('the real --fast CLI exits 0: 0 FP, every BMC family run, no cell unrealized', async t => {
  const started = performance.now()
  const r = await spawnAsync(
    t,
    process.execPath,
    [join('scripts', 'kernel-clean-twin-fuzzer.mts'), '--fast'],
    { cwd: REPO, env: baseEnv, signal: t.signal },
  )
  const ms = performance.now() - started
  checkPerfBudget({
    file: import.meta.filename,
    name: 'clean-twin-fuzzer-fast-lane',
    ms,
    budgetMs: 4500,
  })
  assert.equal(r.status, 0, r.stderr)
  assert.match(
    r.stdout,
    new RegExp(`OK fixtures=\\d+ applied=\\d+ .*fp=0 .*bmc_families=${BMC_FAMILY_IDS.length} `),
  )
  assert.match(r.stdout, / bmc_unrealized=0 /)
})

// The run above stays strict: only the base-pinned gate tolerates a known-live pin the candidate sealed.
test("the run above is the pre-enqueue gate's fuzzer lane minus --allow-sealed-known-live", () => {
  const lane = cleanTwinFuzzGrader('0'.repeat(40))
  assert.deepEqual(
    [lane.entry, ...lane.args],
    [join('scripts', 'kernel-clean-twin-fuzzer.mts'), '--fast', '--allow-sealed-known-live'],
  )
})

test('one corpus walk yields every seed lane non-empty', () => {
  for (const [lane, seeds] of Object.entries(loadAllCorpusSeeds()))
    assert.ok(seeds.length > 0, lane)
})
