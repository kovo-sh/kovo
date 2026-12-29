/**
 * A shard CPU-budget overrun (tests/helpers/shard-cpu-budget.ts `checkShardBudget`, `cpu <n>ms > <n>ms budget`) is
 * timing evidence, like a wall-clock timeout: THE all-timeout classifier (`gateTimeoutFiles`) counts a file whose only
 * failing case is that verdict, so a passing cross-host retry clears it (`crossHostRetryClears`), and the same-head
 * refusal never refuses it as deterministic. A CPU-budget miss beside an assertion failure still fails closed. Pure
 * string fixtures built from the 2026-12-24 gate log.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { formatFailCause } from '../scripts/lib/flake-ledger-sink.mts'
import {
  gateTimeoutFiles,
  isGateTimingLine,
} from '../scripts/lib/kovo-dispatch-unrelated-flake.mts'
import {
  type HeadRefusalIo,
  preEnqueueTimingOnly,
  sameHeadRefusal,
} from '../scripts/lib/merge-train-head-refusal.mts'
import { crossHostRetryClears } from '../scripts/lib/sharded-gate-cross-host-retry.mts'

const QUIRK = 'tests/quirk-matrix-shard-authz.test.ts'
const OTHER = 'tests/some-other-suite.test.ts'
const CPU_FAIL =
  `  FAIL ${QUIRK} (1 unlisted / 6 cases, 17938ms) — quirk matrix shard authz part 1/2 (real seam, zero LLM) > ` +
  'finishes inside its 8000ms CPU-… — cpu 14414ms > 13744ms budget (8000ms x1.72 calibration 75.59ms / 44ms ref ' +
  'over 13 slices; wall 16595ms, not asserted)'
const REAL_EXCERPT = [
  CPU_FAIL,
  `FLAKE_RETRY_FAIL: ${QUIRK} — failed again in isolation (hard FAIL)`,
  '[sharded-gate] GATE_CROSS_HOST_RETRY shard=3/6 from=kovo-worker-2 to=kovo-worker-1 exit=0 files=1 passed=1 ' +
    'failed_again=0 overloaded=0 timed_out=0 decides=fail_stands',
].join('\n')
const ASSERT_FAIL = [
  `  FAIL ${OTHER} (1 unlisted / 4 cases, 210ms) — returns the row — Expected values to be strictly equal`,
  '    - [unlisted] returns the row (tests/some-other-suite.test.ts:12:3)',
  '      AssertionError [ERR_ASSERTION]: Expected values to be strictly equal:',
  '      1 !== 2',
].join('\n')
const SHA = 'a'.repeat(40)
const io = (log: string): HeadRefusalIo => ({ readLog: () => log, mainTouched: () => false })
const ticket = {
  branch: 'agents/x',
  sha: SHA,
  state: 'failed',
  failure: { sha: SHA, logPath: '/gate.log' },
}

test('gateTimeoutFiles: a CPU-budget-only FAIL row is a timeout file', () => {
  assert.deepEqual([...gateTimeoutFiles(REAL_EXCERPT)], [QUIRK])
  assert.ok(isGateTimingLine(CPU_FAIL))
  assert.ok(!isGateTimingLine(ASSERT_FAIL.split('\n')[0]))
  // A within-budget report (`<=`) is no timing evidence.
  assert.ok(!isGateTimingLine('cpu 9000ms <= 13744ms budget (8000ms x1.72 calibration)'))
})

test('gateTimeoutFiles: a CPU-budget miss beside an assertion failure fails closed', () => {
  assert.deepEqual([...gateTimeoutFiles(`${CPU_FAIL}\n${ASSERT_FAIL}`)], [])
  // A file whose CPU-budget case sits beside a non-timing case of its own is no timeout file either.
  const mixed = [
    `  FAIL ${QUIRK} (2 unlisted / 6 cases, 17938ms) — budget — cpu 14414ms > 13744ms budget`,
    '    - [unlisted] finishes inside its 8000ms CPU budget',
    '      cpu 14414ms > 13744ms budget (8000ms x1.72 calibration 75.59ms / 44ms ref over 13 slices)',
    '    - [unlisted] maps every quirk',
    '      Error: unexpected quirk row',
  ].join('\n')
  assert.deepEqual([...gateTimeoutFiles(mixed)], [])
})

test('cross-host retry: a CPU-budget-only failure with a passing retry is host_cleared', () => {
  assert.equal(crossHostRetryClears(REAL_EXCERPT, [QUIRK], [QUIRK], true), true)
  // The retry must pass and run every file.
  assert.equal(crossHostRetryClears(REAL_EXCERPT, [QUIRK], [QUIRK], false), false)
  assert.equal(crossHostRetryClears(REAL_EXCERPT, [QUIRK], [], true), false)
})

test('cross-host retry: the runner types a thrown timeout as a failure, and its FAIL row still decides', () => {
  // The 2026-12-29 gate of tests/merge-gate-recall-ratchet.test.ts: a child of the test hit its own time limit.
  const child =
    `  FAIL ${OTHER} (1 unlisted / 8 cases, 36289ms) — the graders pass inside the budget — ` +
    '{"kind":"inconclusive","fault":"timeout","detail":"timed out (spawnSync bash ETIMEDOUT)"}'
  const cause = (file: string, ...types: string[]) =>
    formatFailCause(
      file,
      types.map(failureType => [{ failureType }]),
    )
  for (const [file, row] of [
    [QUIRK, CPU_FAIL],
    [OTHER, child],
  ] as const) {
    const log = `${cause(file, 'testCodeFailure', 'testCodeFailure')}\n${row}`
    assert.match(log, /"cause":"failure"/)
    assert.equal(crossHostRetryClears(log, [file], [file], true), true, row)
  }
  // A time limit of the runner's own is typed: there the cause decides over the row.
  const row = `  FAIL ${OTHER} (1 unlisted / 2 cases, 25958ms) — loopback — test timed out after 25000ms`
  for (const [types, clears] of [
    [['testTimeoutFailure', 'timeout'], true],
    [['testTimeoutFailure', 'testCodeFailure'], false],
  ] as const) {
    const log = `${cause(OTHER, ...types)}\n${row}`
    assert.equal(crossHostRetryClears(log, [OTHER], [OTHER], true), clears, types.join())
  }
  // One file's typed cause never clears another that the log says nothing of; a torn line proves nothing.
  const two = `${cause(QUIRK, 'timeout')}\n${row}`
  assert.equal(crossHostRetryClears(two, [OTHER], [OTHER], true), false)
  const torn = `GATE_FILE_FAIL_CAUSE {"file":"tes\n${cause(OTHER, 'timeout')}\n${row}`
  assert.equal(crossHostRetryClears(torn, [OTHER], [OTHER], true), false)
})

test('cross-host retry: a CPU-budget failure beside an assertion failure is fail_stands', () => {
  const log = `${CPU_FAIL}\n${ASSERT_FAIL}`
  assert.equal(crossHostRetryClears(log, [QUIRK, OTHER], [QUIRK, OTHER], true), false)
})

test('cross-host retry: a file the shard already passed in isolation never keeps a timeout failure standing', () => {
  // The 2026-12-25 23:08Z gate: OTHER timed out under load and passed its isolated retry; QUIRK timed out twice.
  const load = `[affected-first] FAIL ${OTHER} at +88.2s — stalls — test timed out after 25000ms`
  const flakyPass = `FLAKY_PASS: ${OTHER} — failed under concurrency=24, passed its isolated retry (first run: stalls)`
  const both = [QUIRK, OTHER]
  assert.equal(
    crossHostRetryClears(`${load}\n${flakyPass}\n${REAL_EXCERPT}`, both, both, true),
    true,
  )
  // Without the isolated pass, without the other host's pass, or with nothing but flaky passes, the failure stands.
  assert.equal(crossHostRetryClears(`${load}\n${REAL_EXCERPT}`, both, both, true), false)
  assert.equal(
    crossHostRetryClears(`${load}\n${flakyPass}\n${REAL_EXCERPT}`, both, [QUIRK], true),
    false,
  )
  assert.equal(crossHostRetryClears(`${load}\n${flakyPass}`, [OTHER], [OTHER], true), false)
})

test('same-head refusal: the CPU-budget excerpt is admitted; a plain assertion failure is refused', () => {
  assert.deepEqual(sameHeadRefusal(ticket, SHA, io(REAL_EXCERPT)), { kind: 'admitted' })
  const refused = sameHeadRefusal(ticket, SHA, io(ASSERT_FAIL))
  assert.equal(refused.kind, 'refused')
  assert.deepEqual(refused.kind === 'refused' ? refused.tests : null, [OTHER])
})

test('pre-enqueue: a CPU-budget-only fast-test failure is timing only; an assertion beside it is a verdict', () => {
  const fail = (detail: string, failedFiles: string[], reason = 'fast-test') => ({
    reason,
    detail,
    failedFiles,
  })
  assert.deepEqual(preEnqueueTimingOnly(fail(REAL_EXCERPT, [QUIRK])), [QUIRK])
  assert.equal(preEnqueueTimingOnly(fail(`${CPU_FAIL}\n${ASSERT_FAIL}`, [QUIRK, OTHER])), null)
  assert.equal(preEnqueueTimingOnly(fail(ASSERT_FAIL, [OTHER])), null)
  // A failing file the timing evidence does not name, no failing file, or another reason stays a verdict.
  assert.equal(preEnqueueTimingOnly(fail(CPU_FAIL, [QUIRK, OTHER])), null)
  assert.equal(preEnqueueTimingOnly(fail(CPU_FAIL, [])), null)
  assert.equal(preEnqueueTimingOnly(fail(CPU_FAIL, [QUIRK], 'tsc')), null)
})
