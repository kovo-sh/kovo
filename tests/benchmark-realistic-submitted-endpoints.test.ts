import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { submittedFindingEndpoints } from '../scripts/benchmark-realistic-findings.ts'

const spec = {
  setupSteps: [{ request: { method: 'POST', pathAndQuery: '/admin/planted-setup' } }],
  controls: [{ method: 'GET', path: '/control' }],
  probes: [{ method: 'GET', path: '/orders/2' }],
}

describe('submittedFindingEndpoints', () => {
  test('a persisted verified terminal is the only endpoint submitted', () => {
    const finding = {
      exchangeIds: [],
      evidence: { verifiedTerminal: { method: 'get', endpoint: '/orders/2' } },
    }
    const got = submittedFindingEndpoints({
      finding,
      verifyingSpec: { spec },
      exchangeById: new Map(),
    })
    assert.deepEqual(got, [{ method: 'GET', path: '/orders/2' }])
  })

  test('without a terminal, the verifying spec steps are submitted', () => {
    const got = submittedFindingEndpoints({
      finding: { exchangeIds: [] },
      verifyingSpec: { spec },
      exchangeById: new Map(),
    })
    assert.deepEqual(
      got.map(e => e.path),
      ['/admin/planted-setup', '/control', '/orders/2'],
    )
  })

  test('exchanges are the fallback only when neither source yields an endpoint', () => {
    const got = submittedFindingEndpoints({
      finding: { exchangeIds: ['x1'] },
      verifyingSpec: undefined,
      exchangeById: new Map([['x1', { method: 'delete', pathAndQuery: '/notes/9' }]]),
    })
    assert.deepEqual(got, [{ method: 'DELETE', path: '/notes/9' }])
  })
})
