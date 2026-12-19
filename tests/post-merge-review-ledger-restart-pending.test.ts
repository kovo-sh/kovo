/**
 * A review restarted after an error is in flight again: `foldLedger` reports it `pending` until its own outcome.
 * Before this, an errored review stayed `error` after a new `review_started`, so every landing re-dispatched another
 * kernel post-review run of it (kernel-post-merge-review `ledgerState` skips only `pending`), stacking duplicate
 * local review loops on the merge host (devbox load 125, 2026-12-16).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'

const ctx = (ts: string) => ({
  reviewId: 'kernel-r305-example-0123456789ab',
  base: 'a'.repeat(40),
  head: 'b'.repeat(40),
  landed: ['c'.repeat(40)],
  ts,
})
const started = (ts: string): ledger.LedgerRecord => ({
  kind: 'review_started',
  ...ctx(ts),
  backstopSec: 600,
})
const errored = (ts: string): ledger.LedgerRecord => ({
  kind: 'review_error',
  gateFailures: [],
  ...ctx(ts),
  reason: 'pool fuzz infra fault',
  errorClass: 'review_failed',
})
const one = (records: ledger.LedgerRecord[]) => {
  const reviews = ledger.foldLedger(records).reviews
  assert.equal(reviews.length, 1)
  return reviews[0]
}

test('an errored review stays error until it is restarted', () => {
  const r = one([started('2026-12-16T10:00:00Z'), errored('2026-12-16T10:05:00Z')])
  assert.equal(r.state, 'error')
  assert.equal(r.errorClass, 'review_failed')
})

test('a restart after an error is pending, with the error cleared', () => {
  const r = one([
    started('2026-12-16T10:00:00Z'),
    errored('2026-12-16T10:05:00Z'),
    started('2026-12-16T10:10:00Z'),
  ])
  assert.equal(r.state, 'pending')
  assert.equal(r.errorClass, null)
  assert.equal(r.outcomeAt, null)
  assert.equal(r.reason, undefined)
  assert.equal(r.startedAt, '2026-12-16T10:10:00Z')
})

test('the restarted attempt failing again is an error again', () => {
  const r = one([
    started('2026-12-16T10:00:00Z'),
    errored('2026-12-16T10:05:00Z'),
    started('2026-12-16T10:10:00Z'),
    errored('2026-12-16T10:15:00Z'),
  ])
  assert.equal(r.state, 'error')
  assert.equal(r.outcomeAt, '2026-12-16T10:15:00Z')
})

// A restart after a verdict is a new attempt in flight (post-merge-review-state.mts): before, it stayed `done`, so a
// kernel id whose rejection settled one range re-dispatched every fast-forward landing while its re-run ran.
test('a restart after a finished review is a new attempt in flight', () => {
  const r = one([
    started('2026-12-16T10:00:00Z'),
    {
      kind: 'review_done',
      ...ctx('2026-12-16T10:05:00Z'),
      verdict: 'R305_REJECTED',
      findings: 1,
      openP0: 1,
    } as ledger.LedgerRecord,
    started('2026-12-16T10:10:00Z'),
  ])
  assert.equal(r.state, 'pending')
  assert.equal(r.verdict, undefined)
  assert.equal(r.startedAt, '2026-12-16T10:10:00Z')
})
