/**
 * The dispatcher pre-check on this worktree with the real clean-twin fuzzer (split from
 * `tests/kernel-clean-twin-fuzzer-precheck.test.ts`): its production argv (`--fast`) passes, pinning the real CLI's
 * summary: all seven BMC families, no unrealized cell, no retired-grid lane. It reads a small corpus: the same argv plus
 * the noise lane passes the whole one in `tests/pre-enqueue-clean-twin-fuzz.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { CLEAN_TWIN_FUZZER_REL } from '../scripts/lib/kernel-clean-twin-precheck.mts'
import { cleanTwinPrecheckHarness } from './helpers/clean-twin-precheck-harness.ts'
import { SMALL_CORPUS } from './helpers/clean-twin-small-corpus.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { corpusDirOf } from './helpers/small-fuzz-run.ts'

const scratch = mkdtempSync(join(tmpdir(), 'clean-twin-precheck-real-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

describe('cleanTwinFuzzPrecheck (dispatcher pre-R3-05 hook, real spawn)', () => {
  const { runRealLane } = cleanTwinPrecheckHarness(scratch)
  test('the real fuzzer on this worktree passes the pre-check (the --fast summary)', () => {
    const corpus = corpusDirOf(join(scratch, 'corpus'), SMALL_CORPUS)
    const state = join(scratch, 'state-real')
    const { lines, ms, stderr } = runRealLane(CLEAN_TWIN_FUZZER_REL, state, corpus)
    const name = 'clean-twin-fuzzer-fast-cli'
    checkPerfBudget({ file: import.meta.filename, name, ms, budgetMs: 5000 })
    const pass = lines.find(l => l.includes('KERNEL_CLEAN_TWIN_FUZZ_PASS job=fuzz-stream '))
    assert.match(
      pass ?? lines.join('\n'),
      /OK fixtures=\d+ applied=\d+ skipped=\d+ fp=0 tierb_anchors=[1-9]\d* tierb_checked=[1-9]\d* tierb_recall_flips=\d+ bmc_families=7 bmc_checked=[1-9]\d* bmc_unrealized=0 bmc_tp=[1-9]\d* bmc_missing_guards=0 bmc_tp_cells=[1-9]\d* bmc_indeterminate=\d+ bmc_known_live=\d+ persisted_capsules=[1-9]\d* persisted_mutants=[1-9]\d* persisted_fp=0 persisted_fn=0 persisted_known_drift=\d+ elapsedMs=\d+/,
    )
    assert.doesNotMatch(stderr, /CLEAN_TWIN_FP/)
    // Only a BMC family's declared live pin may print one, each counted in the summary.
    const known = stderr.split('\n').filter(l => l.startsWith('KNOWN_LIVE_P0 '))
    assert.ok(
      known.every(l => l.includes('"bmc":')),
      stderr,
    )
    assert.equal(String(known.length), / bmc_known_live=(\d+) /.exec(pass ?? '')?.[1], stderr)
  })
})
