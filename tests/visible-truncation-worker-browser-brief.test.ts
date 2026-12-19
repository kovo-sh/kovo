/**
 * Visible truncation (never silent): browser visit-report list windows. Hermetic, <5s.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { visitListTruncation } from '../src/server/boundary/browser/scoped-browser-probe-snapshot.ts'

test('visitListTruncation reports only lists that dropped (or may have dropped) items', () => {
  const full = { shown: 3, total: 3, totalIsLowerBound: false }
  assert.deepEqual(
    visitListTruncation({
      links: full,
      forms: full,
      xhrRequests: full,
      allRequests: full,
      blockedOrigins: full,
    }),
    {},
  )
  const out = visitListTruncation({
    links: { shown: 120, total: 300, totalIsLowerBound: false },
    forms: full,
    xhrRequests: full,
    allRequests: { shown: 150, total: 150, totalIsLowerBound: true },
    blockedOrigins: full,
  })
  assert.deepEqual(out, {
    listTruncation: {
      links: { shown: 120, total: 300, totalIsLowerBound: false },
      allRequests: { shown: 150, total: 150, totalIsLowerBound: true },
    },
  })
})
