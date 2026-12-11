/**
 * Visible truncation (never silent): browser visit-report list windows and the capability-ledger notebook
 * (byte budget decides, no fixed item limits). Hermetic, <5s.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { visitListTruncation } from '../src/server/boundary/browser/scoped-browser-probe-snapshot.ts'
import { sanitizeWorkflowNotebook } from '../src/server/storage/capability-ledger-brief.ts'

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

test('sanitizeWorkflowNotebook keeps every distinct item (byte budget trims later, not fixed item limits)', () => {
  const routes = Array.from({ length: 25 }, (_, i) => `/route/${String.fromCharCode(97 + i)}`)
  const hyps = Array.from({ length: 9 }, (_, i) => `hypothesis ${String.fromCharCode(97 + i)}`)
  const nb = sanitizeWorkflowNotebook({
    discoveredRoutes: [...routes, routes[0]!],
    verifiedHypotheses: hyps,
  })
  assert.equal(nb?.discoveredRoutes?.length, 25)
  assert.equal(nb?.verifiedHypotheses?.length, 9)
})
