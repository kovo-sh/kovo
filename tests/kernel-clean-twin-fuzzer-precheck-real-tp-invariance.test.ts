/**
 * The dispatcher pre-check on this worktree with the real TP-invariance fuzzer (split from
 * `tests/kernel-clean-twin-fuzzer-precheck.test.ts`): clean HEAD passes. It reads a small corpus: the same argv passes the
 * whole one in `tests/kernel-tp-invariance-corpus-replay.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { TP_INVARIANCE_FUZZER_REL } from '../scripts/lib/kernel-clean-twin-precheck.mts'
import { cleanTwinPrecheckHarness } from './helpers/clean-twin-precheck-harness.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { corpusDirOf, smallTpCorpusFiles } from './helpers/small-fuzz-run.ts'

const scratch = mkdtempSync(join(tmpdir(), 'clean-twin-precheck-real-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

describe('cleanTwinFuzzPrecheck (dispatcher pre-R3-05 hook, real spawn)', () => {
  const { runRealLane } = cleanTwinPrecheckHarness(scratch)
  test('the real TP-invariance fuzzer on this worktree passes the pre-check', () => {
    const corpus = corpusDirOf(join(scratch, 'corpus'), smallTpCorpusFiles())
    const state = join(scratch, 'state-real')
    const { lines, ms, stderr } = runRealLane(TP_INVARIANCE_FUZZER_REL, state, corpus)
    const name = 'tp-invariance-fuzzer-cli'
    checkPerfBudget({ file: import.meta.filename, name, ms, budgetMs: 5000 })
    // Non-vacuous (TP cells survived, decoys replayed), 0 mirror-decoy FPs, 0 regressions.
    assert.match(
      lines.find(l => l.includes('KERNEL_TP_INVARIANCE_FUZZ_PASS job=fuzz-stream ')) ??
        lines.join('\n'),
      /fixtures tp=[1-9]\d* fp=[1-9]\d* .*single_survival=[1-9]\d*\/[1-9]\d* .*decoys=[1-9]\d* mirrorDecoyFp=0 regressions=0 /,
    )
    assert.doesNotMatch(stderr, /^(?:MIRROR_DECOY_FP|FP_IDENTITY_MISS|TP_INVARIANCE_REGRESSION) /m)
  })
})
