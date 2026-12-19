import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  HostCoverageLedger,
  type CoverageActor,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import { extractResponseDiscoveryEdges } from '../src/server/discovery/blackbox/response-frontier-extractor.ts'

// Proof (P1 candidate 15): black-box discovery edges must only seed obligations on the scanned origin.
const TARGET = 'http://127.0.0.1:1'
const ACTOR: CoverageActor = { role: 'member', authenticated: true }
const GET = { method: 'GET', headers: {}, body: null } as const

function newLedger(): HostCoverageLedger {
  return new HostCoverageLedger({
    actors: [ACTOR],
    oracleFamiliesFor: () => ['f'],
    whiteBox: false,
    dynamicDiscovery: false,
  })
}

function observeRoot(ledger: HostCoverageLedger, link: string): void {
  ledger.observeDiscoveryEdges(
    extractResponseDiscoveryEdges({
      url: `${TARGET}/`,
      request: GET,
      status: 200,
      headers: { link },
      body: '',
    }),
  )
}

/** Settle every on-target row terminally, as a fully worked in-scope frontier would be. */
function settleOnTarget(ledger: HostCoverageLedger): void {
  for (const o of ledger.frontier().pending)
    if (o.origin === TARGET) ledger.settle(o.key, 'enforced_control', 'test', null)
}

describe('coverage discovery edges stay on the scanned origin', () => {
  test('clean twin: a same-origin Link edge seeds an on-target obligation and converges once settled', () => {
    const ledger = newLedger()
    observeRoot(ledger, '</api/items>; rel="collection"')
    const pending = ledger.frontier().pending
    assert.equal(pending.length, 1)
    assert.equal(pending[0]!.origin, TARGET)
    assert.equal(pending[0]!.pathTemplate, '/api/items')
    settleOnTarget(ledger)
    assert.equal(ledger.yieldDecision(), 'coverage_converged')
  })

  test('an off-origin preconnect Link edge seeds no obligation and does not hold the run open', () => {
    const ledger = newLedger()
    observeRoot(ledger, '</api/items>; rel="collection", <https://cdn.example>; rel=preconnect')
    const offOrigin = ledger.frontier().pending.filter(o => o.origin !== TARGET)
    assert.deepEqual(
      offOrigin.map(o => `${o.origin} ${o.method} ${o.pathTemplate}`),
      [],
      'off-origin discovery edges must not mint blackbox_frontier obligations',
    )
    settleOnTarget(ledger)
    assert.equal(ledger.yieldDecision(), 'coverage_converged')
  })
})
