/**
 * The orphan scan's `review_orphaned` mark goes through the one serialized writer (QA bug-hunt 53303ca53):
 * post-merge-review-writer.mts `recordOrphanedReviews` reads the ledger unlocked, then marks each started attempt
 * past its backstop. A `review_done` (or a newer `review_started`) committed between that read and the mark must
 * survive: the mark re-folds under the writer lock and lands only while the attempt is still `started`.
 *
 * The race window is opened deterministically: the scan's per-id log stat (`fs.statSync` on the review log) is the
 * step between its read and its mark, so the test wraps it to append the concurrent row there.
 */
import assert from 'node:assert/strict'
import fs, { mkdtempSync, rmSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  type LedgerRecord,
  appendLedger,
  ledgerPath,
  readLedger,
  reviewLogPath,
} from '../scripts/lib/post-merge-review-ledger.mts'
import { foldReviewStates } from '../scripts/lib/post-merge-review-state.mts'
import { recordOrphanedReviews } from '../scripts/lib/post-merge-review-writer.mts'

const RID = 'rv-orphanmark-0123456789'
const range = {
  reviewId: RID,
  base: 'a'.repeat(40),
  head: 'b'.repeat(40),
  landed: ['c'.repeat(40)],
}
const STARTED_AT = '2026-12-17T10:00:00.000Z'
const LATE_MS = Date.parse(STARTED_AT) + 3_600_000
const started = (ts: string): LedgerRecord => ({
  kind: 'review_started',
  ...range,
  ts,
  backstopSec: 60,
})
const done: LedgerRecord = {
  ...{ kind: 'review_done', ...range, ts: '2026-12-17T10:59:00.000Z', verdict: 'PASS' },
  ...{ findings: 0, openP0: 0 },
}

function setup(t: TestContext): string {
  const stateDir = mkdtempSync(join(tmpdir(), 'pmr-orphan-mark-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  appendLedger(ledgerPath(stateDir), [started(STARTED_AT)])
  return stateDir
}

/** Append `rows` the moment the scan stats this review's log (after its unlocked read, before its mark). */
function concurrentAtLogStat(
  t: TestContext,
  stateDir: string,
  rows: readonly LedgerRecord[],
): void {
  const real = fs.statSync
  const log = reviewLogPath(stateDir, RID)
  let fired = false
  const wrapped = ((path: fs.PathLike, opts?: fs.StatSyncOptions) => {
    if (!fired && String(path) === log) {
      fired = true
      appendLedger(ledgerPath(stateDir), rows)
    }
    return real(path, opts)
  }) as typeof fs.statSync
  fs.statSync = wrapped
  syncBuiltinESMExports()
  t.after(() => {
    fs.statSync = real
    syncBuiltinESMExports()
  })
}

const attemptOf = (stateDir: string) =>
  foldReviewStates(readLedger(ledgerPath(stateDir)).records).get(RID)?.attempt

test('a review_done committed between the orphan scan read and its mark survives', t => {
  const stateDir = setup(t)
  concurrentAtLogStat(t, stateDir, [done])
  const { orphaned, records } = recordOrphanedReviews(stateDir, LATE_MS)
  assert.deepEqual(orphaned, [], 'the settled attempt takes no orphan mark')
  assert.equal(attemptOf(stateDir)?.kind, 'settled')
  assert.equal(records.filter(r => r.kind === 'review_error').length, 0)
  assert.ok(
    records.some(r => r.kind === 'review_done'),
    'returned records include the concurrent verdict',
  )
})

test('a newer review_started committed between the read and the mark is not orphaned', t => {
  const stateDir = setup(t)
  const restart = '2026-12-17T10:59:30.000Z'
  concurrentAtLogStat(t, stateDir, [started(restart)])
  assert.deepEqual(recordOrphanedReviews(stateDir, LATE_MS).orphaned, [])
  const a = attemptOf(stateDir)
  assert.deepEqual([a?.kind, a?.startedAt], ['started', restart])
})

test('clean twin: an unsettled start past its backstop is marked once, and a rescan adds nothing', t => {
  const stateDir = setup(t)
  const first = recordOrphanedReviews(stateDir, LATE_MS)
  assert.deepEqual(
    first.orphaned.map(r => [r.reviewId, r.errorClass]),
    [[RID, 'review_orphaned']],
  )
  assert.equal(attemptOf(stateDir)?.kind, 'orphaned')
  assert.deepEqual(recordOrphanedReviews(stateDir, LATE_MS).orphaned, [])
  assert.equal(
    readLedger(ledgerPath(stateDir)).records.filter(r => r.kind === 'review_error').length,
    1,
  )
})
