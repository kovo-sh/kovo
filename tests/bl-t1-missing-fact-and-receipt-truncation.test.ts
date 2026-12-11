/**
 * Rung-1 (<5s) guard for the bitter-lesson tier-1 purge: composite receipt exchange ids always retain the terminal
 * exchange and emit truncation telemetry.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { MAX_PLAN_EXCHANGES } from '../src/server/run-safety-budgets.ts'
import {
  boundReceiptExchangeIds,
  type ReceiptExchangeIdTruncation,
} from '../src/server/verify/receipt-exchange-ids.ts'

test('receipt exchange-id bounding always retains the terminal exchange and emits truncation telemetry', () => {
  const ids = Array.from({ length: MAX_PLAN_EXCHANGES + 40 }, (_, i) => `ex-${i}`)
  const seen: ReceiptExchangeIdTruncation[] = []
  const kept = boundReceiptExchangeIds(ids, 'ex-terminal', 'unit', t => seen.push(t))
  assert.equal(kept.length, MAX_PLAN_EXCHANGES)
  assert.equal(kept.at(-1), 'ex-terminal')
  assert.equal(seen.length, 1)
  assert.deepEqual(seen[0], {
    site: 'unit',
    cap: MAX_PLAN_EXCHANGES,
    total: ids.length + 1,
    dropped: 41,
    terminalRetained: true,
  })
  // Terminal already listed past the cap: still kept (exactly once).
  const late = boundReceiptExchangeIds([...ids, 'ex-terminal'], 'ex-terminal', 'unit', t =>
    seen.push(t),
  )
  assert.equal(late.filter(id => id === 'ex-terminal').length, 1)
  assert.equal(late.at(-1), 'ex-terminal')
  // Within the ceiling: no truncation, no telemetry, terminal appended once.
  const small = boundReceiptExchangeIds(['a', 'b', 'a'], 'b', 'unit', () =>
    assert.fail('no truncation expected'),
  )
  assert.deepEqual(small, ['a', 'b'])
})
