/**
 * A red gate whose log also holds a failure no test file names (a STALE quarantine entry, a bare `FAIL:`, a summary that
 * counts more failed files than are named) is never called flaky, main-red or cleared on another host because of the
 * files it does name: that failure is the branch's. One pin per gate path that reads the failing-file list
 * (scripts/lib/gate-failure-naming.mts), each with the same log without the unnamed failure as its positive control.
 * merge-batch-flake-attribution-stale-quarantine.test.ts pins FLAKY_UNREACHABLE and force-land.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { crossHostClearedFailures } from '../scripts/lib/kernel-branch-flake-retry.mts'
import {
  classifyMergeResult,
  extractMergeErrorSummary,
} from '../scripts/lib/kovo-dispatch-merge-failure.mts'
import { createMainRedClassifier } from '../scripts/lib/merge-batch-main-red.mts'
import { conclusive } from '../scripts/lib/merge-infra-verdict.mts'
import { timingOnlyGateLog } from '../scripts/lib/merge-train-head-refusal.mts'
import type { FailedCases } from '../scripts/lib/scoped-rerun-verdict.mts'
import { crossHostRetryClears } from '../scripts/lib/sharded-gate-cross-host-retry.mts'

const X = 'tests/slow.test.ts'
const CASE = 'renders big table'
const PHASE = 'fast behavioral suites / quarantine / orphan check'
const START = 'Scoped fast-test run: 2/2 file(s) selected (concurrency=2)'
const summary = (failed: number) =>
  `Fast-test summary (30s): ${2 - failed}/2 files passed, ${failed} failed (5/6 cases passed)`
const ROWS = [
  'Failing test files (unlisted failures):',
  `  FAIL ${X} (1 unlisted / 3 cases, 25958ms) — ${CASE} — test timed out after 25000ms`,
  `    - [unlisted] ${CASE} (${X}:9:3)`,
  `      error: 'test timed out after 25000ms'`,
]
/** A worker-gate run that fails in its fast-test phase, whose tail repeats the run's last lines as the real one does. */
const gate = (failed: number, extra: readonly string[]) => {
  const fast = [summary(failed), ...ROWS, ...extra]
  return [
    ...[START, ...fast, '== phase summary', `  FAIL        30.0s  ${PHASE}`],
    ...[`worker-gate: FAILED_PHASES=${PHASE}`, `-- FAIL ${PHASE} (last 12 log lines)`],
    ...[...fast.map(l => `   | ${l}`), 'worker-gate: FAIL (42s)', ''],
  ].join('\n')
}
const NAMED = gate(1, [])
const UNNAMED: readonly (readonly [string, string])[] = [
  [
    'a STALE quarantine entry',
    gate(1, [
      'Stale quarantine entries (1 — remove from tests/QUARANTINE.json):',
      '  STALE tests/other.test.ts :: old case passes now',
    ]),
  ],
  [
    'a bare FAIL: line',
    gate(1, ['FAIL: benchmarks/results/ drift detected during fast-test run (1 change(s)):']),
  ],
  ['a failed file it only counts', gate(2, [])],
]

test('dispatch: a bounce with an unnamed failure goes to repair, not to a flake re-merge', () => {
  // The re-merge needs flake evidence other than a timeout, which the gate's own cross-host retry settles.
  const PASSED_ALONE = `FLAKY_PASS: ${X} — failed under concurrency=2, passed its isolated retry\n`
  const reason = (log: string, evidence = PASSED_ALONE) =>
    classifyMergeResult(
      {
        exit: 1,
        status: 'GATE_FAILED',
        line: 'merge-train: GATE_FAILED agents/s',
        summary: extractMergeErrorSummary(`${evidence}${log}`),
      },
      { touchesKernel: false },
      () => ({ kind: 'known', files: ['scripts/widget.mts'] }),
    ).reason
  assert.equal(reason(NAMED), 'unrelated_gate_flake')
  assert.equal(reason(NAMED, ''), 'fast-test')
  // Both hosts of a sharded gate timed out on the file: an excerpt does not separate the runs, and counts it once.
  assert.equal(reason(`${NAMED}${NAMED.replaceAll('(30s)', '(31s)')}`), 'unrelated_gate_flake')
  for (const [what, log] of UNNAMED) assert.equal(reason(log), 'fast-test', what)
  // The phase tail was cut before the entry: its own row still reaches the excerpt.
  const noTail = UNNAMED[0]![1].replace(/^ {3}\|.*\n/gm, '')
  assert.equal(reason(noTail), 'fast-test')
})

test('merge-batch: files red or flaky on base do not make a gate with an unnamed failure main-red or noise', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-unattributed-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const logPath = join(dir, 'gate.log')
  const classify = async (log: string, baseFails: number) => {
    writeFileSync(logPath, log)
    let runs = 0
    const classifier = createMainRedClassifier({
      repo: dir,
      rerunOnBase: async ({ ranOn }) => {
        ranOn(runs < 3 ? 'n-1' : 'n-2')
        runs += 1
        return conclusive<FailedCases>(runs <= baseFails ? { [X]: [CASE] } : {})
      },
      say: () => {},
      isKernelTest: () => false,
      openFlakyTests: () => new Set(),
      rerunChecksOnBase: async () => conclusive({ failing: new Map() }),
    })
    const v = await classifier.classify({
      baseSha: 'a'.repeat(40),
      logPath,
      typecheck: 'not_asked',
    })
    return { mainRed: v.mainRed, flakyOnly: v.flakyOnly, unknown: v.unknown, tests: v.tests }
  }
  const RED = 6
  const FLAKY = 1
  const blame = { mainRed: false, flakyOnly: false, unknown: null }
  assert.deepEqual(await classify(NAMED, RED), { ...blame, mainRed: true, tests: [X] })
  assert.deepEqual(await classify(NAMED, FLAKY), { ...blame, flakyOnly: true, tests: [] })
  for (const [what, log] of UNNAMED) {
    assert.deepEqual(await classify(log, RED), { ...blame, tests: [X] }, what)
    assert.deepEqual(await classify(log, FLAKY), { ...blame, tests: [] }, what)
  }
})

test('sharded gate: a pass on another host does not clear an unnamed failure', () => {
  assert.equal(crossHostRetryClears(NAMED, [X], [X], true), true)
  for (const [what, log] of UNNAMED)
    assert.equal(crossHostRetryClears(log, [X], [X], true), false, what)
})

test('kernel branch: a clean cross-host retry does not clear an unnamed failure', () => {
  const sharded = (log: string) =>
    `==== shard 1/2 @ n-1 (exit 1)\n${log}\n==== shard 1/2 @ n-2 (exit 0, cross-host retry of n-1)\n` +
    '[sharded-gate] GATE_CROSS_HOST_RETRY shard=1/2 from=n-1 to=n-2 exit=0 files=1 passed=1 failed_again=0\n' +
    `GATE_FILE_MS {"${X}":900}\nworker-gate: PASS (9s)\n`
  assert.deepEqual(crossHostClearedFailures(sharded(NAMED)), { kind: 'cleared', tests: [X] })
  for (const [what, log] of UNNAMED) {
    const v = crossHostClearedFailures(sharded(log))
    assert.match(v.kind === 'not-cleared' ? v.reason : '', /no test file names/, what)
  }
})

test('speculative train: a gate with an unnamed failure did not fail on timing alone', () => {
  assert.equal(timingOnlyGateLog(NAMED), true)
  for (const [what, log] of UNNAMED) assert.equal(timingOnlyGateLog(log), false, what)
})
