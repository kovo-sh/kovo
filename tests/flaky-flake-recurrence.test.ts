/**
 * Chronic retry-pass flakes get one owner (FLAKY-TESTS a+b): a flake-ledger file with FLAKY_PASS on >= 2 distinct
 * base SHAs is lifted into the flaky ledger by merge-batch and owned by exactly one fix worker; one SHA is not
 * recurrence. Real processes end to end: `scripts/merge-batch.mjs` (NOOP branch, so no gate runs) against a temp
 * repo whose `scripts/kovo-dispatch.mjs` is a stub dispatcher that prints the start marker and stays alive (a live
 * owner; tests/helpers/flaky-merge-batch-sandbox.ts), then
 * `scripts/merge-queue-daemon.mjs --status` for the owner. A fix landing followed by recurrence on two new SHAs takes
 * the existing flaky_structural rule (one ticket line, no second worker).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  appendFlakyRows,
  flakyStructuralLogPath,
  readFlakyRows,
} from '../scripts/lib/flaky-test-ledger.mts'
import { flakyMergeBatchSandbox } from './helpers/flaky-merge-batch-sandbox.ts'

const FILE = 'tests/chronic-race.test.ts'
const STREAM = 'fix-flaky-chronic-race'
const sha = (c: string) => c.repeat(40)

/** Ample pool; the stub dispatcher stays alive, so the owner is live on every later run. */
function scratch(t: TestContext) {
  const s = flakyMergeBatchSandbox(t, { availGb: 32 })
  return { ...s, seed: (shas: string[], hour0 = 1) => s.seed(FILE, shas, hour0) }
}

test('flake-ledger FLAKY_PASS on 2 base SHAs -> exactly one fix owner, shown by --status', t => {
  const s = scratch(t)
  s.seed([sha('a'), sha('b'), sha('a')])
  const err = s.mergeBatch()
  assert.match(err, new RegExp(`FLAKY_SPAWNED test=${FILE} stream=${STREAM}`))
  const rows = readFlakyRows(s.stateDir)
  const recurring = rows.filter(r => r.kind === 'flaky_test')
  assert.deepEqual(
    recurring.map(r =>
      r.kind === 'flaky_test' ? [r.origin, r.baseSha, r.fails, r.quarantine] : [],
    ),
    [
      ['flake_ledger', sha('a'), 2, 'none:gate-passed'],
      ['flake_ledger', sha('b'), 1, 'none:gate-passed'],
    ],
  )
  assert.equal(s.dispatched().length, 1)
  const brief = readFileSync(join(s.stateDir, 'flaky-dispatch', `${STREAM}.prompt.md`), 'utf8')
  assert.match(brief, /FLAKY_PASS in flake-ledger\.jsonl/)
  assert.doesNotMatch(
    brief,
    /QUARANTINE\.json/,
    'a gate-passed flake has no quarantine entry to remove',
  )
  assert.match(s.status(), new RegExp(`${FILE} x2 .*owner=${STREAM}`))

  // A re-sweep never duplicates rows; a third SHA adds evidence but never a second worker.
  s.mergeBatch()
  assert.equal(readFlakyRows(s.stateDir).filter(r => r.kind === 'flaky_test').length, 2)
  s.seed([sha('c')], 5)
  s.mergeBatch()
  assert.equal(readFlakyRows(s.stateDir).filter(r => r.kind === 'flaky_test').length, 3)
  assert.equal(s.dispatched().length, 1)
})

test('flake-ledger FLAKY_PASS on one base SHA is not recurrence: no flaky rows, no owner', t => {
  const s = scratch(t)
  s.seed([sha('a'), sha('a'), sha('a')])
  s.mergeBatch()
  assert.deepEqual(readFlakyRows(s.stateDir), [])
  assert.match(s.status(), /flaky_tests: {9}-/)
})

test('recurrence on 2 new SHAs after the owner fix landed -> one flaky_structural ticket, no second worker', t => {
  const s = scratch(t)
  s.seed([sha('a'), sha('b')])
  s.mergeBatch()
  appendFlakyRows(s.stateDir, [
    {
      kind: 'flaky_fix_landed',
      test: FILE,
      stream: STREAM,
      sha: sha('f'),
      ts: '2026-12-12T10:00:00.000Z',
    },
  ])
  s.seed([sha('c')], 11) // one post-fix SHA: not yet a recurrence
  s.mergeBatch()
  assert.equal(readFlakyRows(s.stateDir).filter(r => r.kind === 'flaky_structural').length, 0)
  s.seed([sha('d')], 12)
  s.mergeBatch()
  s.mergeBatch()
  const rows = readFlakyRows(s.stateDir)
  assert.equal(rows.filter(r => r.kind === 'flaky_structural').length, 1)
  assert.equal(s.dispatched().length, 1)
  assert.match(
    readFileSync(flakyStructuralLogPath(s.stateDir), 'utf8'),
    /FLAKY_STRUCTURAL test=tests\/chronic-race/,
  )
})
