/**
 * QA f79484f9e P1 (attributeGateFailure): FLAKY_UNREACHABLE lands a red batch only when EVERY failure of the gate maps
 * to an unreachable flaky file. A fast-test phase that also failed on a stale quarantine entry (`  STALE …`), a
 * runner-level `FAIL:` (results drift, a pool shard error) or a summary counting more failed files than the log names
 * failed for a reason no flaky file accounts for: the blame is kept, and force-land refuses it the same way
 * (`unattributable_failure`). Hermetic: synthetic worker-gate / run-fast-tests output, injected attribution io.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  type FlakeAttributionIo,
  attributeGateFailure,
  unnamedGateFailures,
} from '../scripts/lib/merge-batch-flake-attribution.mts'
import { checkForceLand } from '../scripts/lib/merge-train-force-land.mts'
import { X, forceLandFixture } from './helpers/force-land-fixture.ts'

const CASE = 'settles the async queue'
const FAST_PHASE = 'fast behavioral suites / quarantine / orphan check'
const START =
  'Scoped fast-test run: 2/2 file(s) selected (skipped full 9-suite corpus; concurrency=2)\n'
const FAIL_LINES = `\nFailing test files (unlisted failures):\n  FAIL ${X} (1 unlisted / 3 cases, 12ms) — boom\n    - [unlisted] ${CASE} (${X}:9:3)\n`
const summary = (failed: number) =>
  `Fast-test summary (3s): ${2 - failed}/2 files passed, ${failed} failed (5/6 cases passed)\n`
/** One worker-gate run whose only failed phase is the fast-test phase. */
const gate = (fast: string) =>
  `== gate scope\nmode=graph (test)\n${START}${fast}\n== phase summary\n  PASS        3.1s  typecheck\n` +
  `  FAIL        9.0s  ${FAST_PHASE}\nworker-gate: FAILED_PHASES=${FAST_PHASE}\n\nworker-gate: FAIL (42s)\n`
const STALE = `\nStale quarantine entries (1 — remove from tests/quarantine.json):\n  STALE tests/other.test.ts :: old case passes now\n`
const DRIFT = `\nFAIL: benchmarks/results/ drift detected during fast-test run (1 change(s)):\n  - results/a.json\n`

const io: FlakeAttributionIo = {
  openFlakyTests: () => new Set([X]),
  isKernelTest: () => false,
  kernelLane: () => [],
  diff: () => ({ kind: 'changed', files: ['scripts/tool.mts'] }),
  reach: () => ({ kind: 'closure', tests: new Set(['tests/tool.test.ts']) }),
}
const M = [{ name: 'b1', sha: 'a'.repeat(40) }]

test('a flaky-unreachable failure alone lands (positive control)', () => {
  const log = gate(`${summary(1)}${FAIL_LINES}`)
  assert.deepEqual(unnamedGateFailures(log), [])
  assert.deepEqual(attributeGateFailure(log, M, io), {
    kind: 'attributed',
    tests: [{ test: X, cases: [CASE] }],
  })
})

test('a stale quarantine entry, a runner FAIL: line or an unnamed failed file keeps the blame', () => {
  const cases: [string, RegExp][] = [
    [gate(`${summary(1)}${FAIL_LINES}${STALE}`), /STALE tests\/other\.test\.ts :: old case/],
    [gate(`${summary(1)}${FAIL_LINES}${DRIFT}`), /FAIL: benchmarks\/results\/ drift/],
    [gate(`${summary(2)}${FAIL_LINES}`), /summaries count 2 failed file\(s\), 1 named/],
  ]
  for (const [log, why] of cases) {
    const v = attributeGateFailure(log, M, io)
    assert.equal(v.kind, 'keep', log)
    assert.match(v.kind === 'keep' ? v.reason : '', why)
  }
  // The sharded gate's own head line is not a runner-level failure.
  assert.deepEqual(unnamedGateFailures('[sharded-gate] FAIL: shard 1/2 @ n-1 exited 1\n'), [])
})

test('a planned file that never reached a verdict keeps the blame: the failed run abandoned it', () => {
  const plan = `GATE_FILE_PLAN {"files":["${X}","tests/queued.test.ts"]}\nGATE_FILE_VERDICT {"file":"${X}","verdict":"fail"}\n`
  const log = (queued: string) =>
    gate(
      `${plan}${summary(1)}${FAIL_LINES}\nGATE_FILE_VERDICT {"file":"tests/queued.test.ts","verdict":"${queued}"}\n`,
    )
  const v = attributeGateFailure(log('aborted'), M, io)
  assert.match(
    v.kind === 'keep' ? v.reason : '',
    /1 planned test file\(s\) never reached a verdict/,
  )
  assert.equal(attributeGateFailure(log('pass'), M, io).kind, 'attributed', 'positive control')
})

test('force-land refuses a flaky-unreachable failure beside a stale quarantine entry', t => {
  const s = forceLandFixture(t)
  const sha = s.head('agents/tool', { 'scripts/tool.mts': 'export const a = 2\n' })
  const log = join(s.stateDir, 'stale.log')
  writeFileSync(log, gate(`${summary(1)}${FAIL_LINES}${STALE}`))
  const ticket = {
    branch: 'agents/tool',
    sha,
    state: 'failed',
    status: 'GATE_FAILED',
    logPath: log,
    failure: { logPath: log, failedTests: [X] },
  }
  const env = { repo: s.repo, queueDir: s.queueDir, stateDir: s.stateDir, tickets: [ticket] }
  const c = checkForceLand(env, 'agents/tool')
  assert.equal(c.kind === 'refused' && c.code, 'unattributable_failure', JSON.stringify(c))
  writeFileSync(log, gate(`${summary(1)}${FAIL_LINES}`))
  assert.equal(checkForceLand(env, 'agents/tool').kind, 'eligible', 'positive control')
})
