/**
 * DEVEX-FRICTION-FIX a: `pre-enqueue-tree-cache.jsonl` retention is TTL-only (scripts/lib/pre-enqueue-receipt-retention.mts).
 * A receipt inside the 60m freshness window is never evicted (a landing burst of > 64 live `suites` receipts keeps
 * all of them); past the high-water mark only expired rows go.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { retainReceiptRows } from '../scripts/lib/pre-enqueue-receipt-retention.mts'
import { ATTESTATION_WINDOW_MS } from '../scripts/lib/pre-enqueue-tree-attestation.mts'

const NOW = 10 * ATTESTATION_WINDOW_MS
const row = (id: number, ageMs: number, kind: 'suites' | 'static-only' = 'suites') => ({
  id,
  passedAt: NOW - ageMs,
  coverage: { kind },
})
const window = (room: number) => ({ now: NOW, windowMs: ATTESTATION_WINDOW_MS, room })

test('a burst of 121 live suites receipts within the 60m window is kept whole', () => {
  const rows = Array.from({ length: 121 }, (_, i) => row(i, (i * ATTESTATION_WINDOW_MS) / 121))
  const r = retainReceiptRows(rows, window(511))
  assert.equal(r.evicted, 0)
  assert.equal(r.liveOverflow, 0)
  assert.deepEqual(r.kept, rows)
})

test('under the high-water mark expired rows stay (the no_ticket_attestation:expired diagnosis)', () => {
  const rows = [row(1, ATTESTATION_WINDOW_MS + 1), row(2, 1000)]
  assert.deepEqual(retainReceiptRows(rows, window(511)), {
    kept: rows,
    evicted: 0,
    liveOverflow: 0,
  })
})

test('past the high-water mark only expired rows go; live rows of every coverage survive, even past it', () => {
  const expired = Array.from({ length: 5 }, (_, i) => row(i, ATTESTATION_WINDOW_MS + 1 + i))
  const live = Array.from({ length: 6 }, (_, i) =>
    row(100 + i, i * 1000, i % 2 ? 'static-only' : 'suites'),
  )
  const mixed = [expired[0]!, live[0]!, expired[1]!, ...live.slice(1), ...expired.slice(2)]
  const r = retainReceiptRows(mixed, window(4))
  assert.deepEqual(r.kept, live, 'file order kept, every live row kept')
  assert.equal(r.evicted, 5)
  assert.equal(r.liveOverflow, 2, '6 live rows over a room of 4 are reported, never cut')
  const atEdge = retainReceiptRows([row(1, ATTESTATION_WINDOW_MS), row(2, 0)], window(1))
  assert.equal(atEdge.evicted, 0, 'a row exactly at the window edge is still live')
})
