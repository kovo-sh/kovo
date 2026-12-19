/**
 * post-merge-review-writer.mts `commitTerminal` is gated on the attempt it was started for (QA baba2828c P2): a late
 * child of an orphaned attempt (`review_started` t1, orphan-marked, then a fresh `review_started` t2) appends nothing
 * onto the newer attempt; its own orphaned attempt still takes its real outcome; a manual run (never started) writes.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  type LedgerRecord,
  appendLedger,
  readLedger,
} from '../scripts/lib/post-merge-review-ledger.mts'
import { commitTerminal, uncommittedNote } from '../scripts/lib/post-merge-review-writer.mts'

const RID = 'kernel-r305-writer-gate-0123456789ab'
const range = {
  reviewId: RID,
  base: 'a'.repeat(40),
  head: 'b'.repeat(40),
  landed: ['c'.repeat(40)],
}
const started = (ts: string): LedgerRecord => ({
  kind: 'review_started',
  ...range,
  ts,
  backstopSec: 60,
})
const orphaned = (ts: string): LedgerRecord => ({
  ...{ kind: 'review_error', ...range, ts, reason: 'orphaned' },
  ...{ errorClass: 'review_orphaned', gateFailures: [] },
})
const done = (ts: string): LedgerRecord => ({
  ...{
    kind: 'review_done',
    ...range,
    ts,
    verdict: 'R305_APPROVED',
    findings: 0,
    openP0: 0,
    tier: 'opus',
  },
})

function ledgerWith(t: TestContext, rows: LedgerRecord[]): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pmr-writer-gate-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const ledger = join(dir, 'post-merge-reviews.jsonl')
  appendLedger(ledger, rows)
  return ledger
}

const settle = (ledger: string, startedAt: string | null) =>
  commitTerminal(ledger, { reviewId: RID, startedAt }, () => ({
    rows: [done('t9')],
    value: 'settled',
  }))

test('a late child of an orphaned attempt never writes onto the newer attempt', t => {
  const ledger = ledgerWith(t, [started('t1'), orphaned('t2'), started('t3')])
  const c = settle(ledger, 't1')
  assert.equal(c.kind, 'superseded')
  assert.ok(c.kind === 'superseded' && c.attempt.startedAt === 't3')
  assert.equal(
    uncommittedNote(c as Exclude<typeof c, { kind: 'committed' }>),
    'attempt superseded by the one started t3 (started)',
  )
  assert.equal(readLedger(ledger).records.length, 3, 'nothing appended')
})

test('clean twin: the orphaned attempt itself still takes its real outcome; a manual run writes', t => {
  const own = ledgerWith(t, [started('t1'), orphaned('t2')])
  assert.deepEqual(settle(own, 't1'), { kind: 'committed', value: 'settled' })
  assert.equal(readLedger(own).records.at(-1)?.kind, 'review_done')
  const manual = ledgerWith(t, [started('t1'), orphaned('t2')])
  assert.equal(settle(manual, null).kind, 'committed')
})
