/**
 * Auto-salvage only expands a repair lease when the merge gate proved a test-only failure: a FAILED_PHASES record whose
 * phases are all collateral (INFRA / KILLED / ABORTED, e.g. an OOM-killed fast suite) proves nothing about the named
 * test files, so planAutoSalvage refuses it (non_test_failure) instead of treating "no FAIL phase" as all-fast-test.
 */
import { it } from 'node:test'
import assert from 'node:assert/strict'
import { planAutoSalvage, type LeaseHolders } from '../scripts/lib/kovo-dispatch-repair-brief.mts'

const TS = 'tests/widget-render.test.ts'
const free: LeaseHolders = async files => new Map(files.map(f => [f, []]))
const gateLog = (...lines: string[]) =>
  ['Fast-test summary (x): 9/10 files passed, 1 failed', ...lines].join('\n')

it('refuses to salvage a gate whose failed phases are all infra or killed', async () => {
  for (const status of ['INFRA', 'KILLED', 'ABORTED']) {
    const log = gateLog(
      'worker-gate: FAILED_PHASES=fast behavioral suites',
      `  ${status}    41.2s  fast behavioral suites`,
      `FAIL ${TS}`,
    )
    assert.deepEqual(
      await planAutoSalvage(log, free),
      { kind: 'refused', reason: 'non_test_failure', files: [TS] },
      status,
    )
  }
  // The same files under a real FAIL phase stay salvageable.
  const real = gateLog(
    'worker-gate: FAILED_PHASES=fast behavioral suites',
    '  FAIL    41.2s  fast behavioral suites',
    `FAIL ${TS}`,
  )
  assert.equal((await planAutoSalvage(real, free)).kind, 'salvage')
})
