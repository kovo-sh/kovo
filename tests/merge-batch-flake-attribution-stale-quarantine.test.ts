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
  mayLandRedGate,
  runCoverageGap,
} from '../scripts/lib/merge-batch-flake-attribution.mts'
import { readGateFailures } from '../scripts/lib/gate-failure-naming.mts'
import { checkForceLand } from '../scripts/lib/merge-train-force-land.mts'
import { gateLogFailedTests } from '../scripts/lib/pre-enqueue-refail.mts'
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
  reach: lists => ({
    kind: 'reached',
    reaches: lists.map(() => ({ kind: 'closure', tests: new Set(['tests/tool.test.ts']) })),
  }),
}
const M = [{ name: 'b1', sha: 'a'.repeat(40) }]

test('a flaky-unreachable failure alone lands (positive control)', () => {
  const log = gate(`${summary(1)}${FAIL_LINES}`)
  assert.deepEqual(readGateFailures(log, 'log').unattributed, [])
  assert.deepEqual(attributeGateFailure(log, M, io), {
    kind: 'attributed',
    tests: [{ test: X, cases: [CASE] }],
  })
})

test('a reach nobody could compute clears nothing: the red gate does not land', () => {
  const unanswered: FlakeAttributionIo = {
    ...io,
    reach: () => ({ kind: 'no_verdict', reason: 'no pool node answered' }),
  }
  const verdict = attributeGateFailure(gate(`${summary(1)}${FAIL_LINES}`), M, unanswered)
  assert.equal(verdict.kind, 'unanswered')
  assert.match(JSON.stringify(verdict), /no pool node answered/)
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
  assert.deepEqual(
    readGateFailures('[sharded-gate] FAIL: shard 1/2 @ n-1 exited 1\n', 'log').unattributed,
    [],
  )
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

const shard = (spec: string, note: string, run: string) =>
  `\n==== shard ${spec} @ kovo-worker-1 (exit ${note})\n[sharded-gate] shard ${spec}: head=2 batches=- deliver_ms=-\n${run}\n`
const retry = (spec: string, rc: number, run: string) =>
  `\n==== shard ${spec} @ kovo-worker-2 (exit ${rc}, cross-host retry of kovo-worker-1)\n` +
  `[sharded-gate] GATE_CROSS_HOST_RETRY shard=${spec} from=kovo-worker-1 to=kovo-worker-2 exit=${rc}\n${run}\n`
const RED = gate(`${summary(1)}${FAIL_LINES}`)
const GREEN = `${START}${summary(0)}\nworker-gate: PASS (9s)\n`
const HEAD = `[sharded-gate] FAIL: shard 1/2 @ kovo-worker-1 exited 1; siblings cancelled\n  FAIL ${X} (1 unlisted / 3 cases, 12ms) — boom\n`

test('a file that fails on both hosts of a sharded gate is one named failure, not an unnamed one', t => {
  const log = `${HEAD}${shard('1/2', '1', RED)}${shard('2/2', '0', GREEN)}${retry('1/2', 1, RED)}`
  assert.deepEqual(readGateFailures(log, 'log').unattributed, [])
  const landed = { kind: 'attributed', tests: [{ test: X, cases: [CASE] }] }
  assert.deepEqual(attributeGateFailure(log, M, io), landed)

  // The gate went on after another shard's timeout was cleared on a second host: two more runs in the log.
  const SLOW = 'tests/slow.test.ts'
  const timedOut = gate(
    `${summary(1)}\n  FAIL ${SLOW} (1 unlisted / 3 cases, 60025ms) — <timeout> — TIMEOUT (>55s)\n`,
  )
  const cleared = `[sharded-gate] HOST_TIMEOUT_CLEARED shard=2/2 from=kovo-worker-1 to=kovo-worker-2 files=${SLOW}\n`
  const long =
    `${HEAD}${cleared}${shard('2/2', '1', timedOut)}${shard('1/2', '1', RED)}${shard('3/3', '0', GREEN)}` +
    `${retry('2/2', 0, GREEN)}${retry('1/2', 1, RED)}`
  assert.deepEqual(readGateFailures(long, 'log').unattributed, [])
  assert.deepEqual(attributeGateFailure(long, M, io), landed)

  const s = forceLandFixture(t)
  const sha = s.head('agents/tool', { 'scripts/tool.mts': 'export const a = 2\n' })
  const ticket = {
    ...{ branch: 'agents/tool', sha, state: 'failed', status: 'GATE_FAILED', logPath: s.redLog },
    failure: { logPath: s.redLog, failedTests: [X] },
  }
  const env = { repo: s.repo, queueDir: s.queueDir, stateDir: s.stateDir, tickets: [ticket] }
  const mayLand = (body: string) => {
    writeFileSync(s.redLog, body)
    return mayLandRedGate(s.redLog, { stateDir: s.stateDir, isKernelTest: () => false })
  }
  assert.ok(mayLand(long))
  assert.ok(mayLand(log))
  // Force-land and the re-enqueue refail check read the same failing tests: the cleared timeout is none of them.
  for (const body of [log, long]) {
    writeFileSync(s.redLog, body)
    const failedTests = gateLogFailedTests(s.redLog, []) // what the train records at the failure
    const failure = { ...ticket.failure, failedTests }
    const c = checkForceLand({ ...env, tickets: [{ ...ticket, failure }] }, 'agents/tool')
    const eligible = [{ test: X, kind: 'flaky_unreachable' }]
    assert.deepEqual(c.kind === 'eligible' && c.attribution, eligible, JSON.stringify(c))
    assert.deepEqual(failedTests, [X])
  }
  assert.deepEqual(gateLogFailedTests(s.redLog, [X]), [], "main's own red tests are left out")
})

test('a shard with only build consumers prints the prebuild split and finishes in one fast run', () => {
  // Real order (2026-12-22 gate log, shard 1/5's retry): the split, how many files each run gets, one run per group.
  const split = (now: number, late: number, runs: number) =>
    `== fast-suite split (background prebuild)\n` +
    `fast suites: ${now} start now, ${late} build consumer(s) wait for the background prebuild\n` +
    `${`${START}${summary(0)}`.repeat(runs)}\nworker-gate: PASS (9s)\n`
  assert.equal(runCoverageGap(split(0, 1, 1), true), null)
  assert.equal(runCoverageGap(split(2, 1, 2), true), null)
  assert.match(String(runCoverageGap(split(2, 1, 1), true)), /ran 2 fast runs, 1 summarised/)
  const noCount = split(0, 1, 1).replace(/^fast suites: .*\n/m, '')
  assert.match(String(runCoverageGap(noCount, true)), /ran 2 fast runs, 1 summarised/)
})

test('a failed file one run counts and does not name keeps the blame, whatever the other runs name', () => {
  const short = gate(`${summary(2)}${FAIL_LINES}`)
  const other = gate(`${summary(1)}${FAIL_LINES.replaceAll(X, 'tests/other.test.ts')}`)
  const twoRuns = gate(`${summary(1)}${START}${summary(1)}${FAIL_LINES}`)
  const logs = [
    `${HEAD}${shard('1/2', '1', short)}${shard('2/2', '0', GREEN)}${retry('1/2', 1, RED)}`,
    `${HEAD}${shard('1/2', '1', RED)}${shard('2/2', '0', GREEN)}${retry('1/2', 1, short)}`,
    `${HEAD}${shard('1/2', '1', short)}${shard('2/2', '1', other)}`,
    twoRuns,
  ]
  for (const log of logs) {
    assert.match(
      readGateFailures(log, 'log').unattributed.join(),
      /^fast-test summaries count \d failed file/,
    )
    assert.equal(attributeGateFailure(log, M, io).kind, 'keep')
  }
})

test("a cut-off shard keeps the blame: its retry's final line is not the shard's", () => {
  const cut = RED.replace(/\nworker-gate: FAIL \(42s\)\n/, '')
  const log = `${HEAD}${shard('2/2', '0', GREEN)}${shard('1/2', '1', cut)}${retry('1/2', 1, RED)}`
  const v = attributeGateFailure(log, M, io)
  assert.match(v.kind === 'keep' ? v.reason : '', /shard 1\/2: no final `worker-gate/)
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
