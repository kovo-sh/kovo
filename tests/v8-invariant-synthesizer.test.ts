/**
 * Structural capability-surface classification (`classifySurface`), the surviving runtime primitive of the
 * deleted v8 white-box invariant synthesizer (now used by Phase-0 stateful API dependency synthesis).
 * Uses strictly synthetic domain fixtures (no benchmark literals, routes, or app names).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { classifySurface, type CapabilitySurface } from '../src/server/invariant-runtime-parity.ts'

describe('classifySurface: structural capability surfaces', () => {
  test('classifies REST, batch, SSE, GraphQL, WS, webhook, async worker, IdP, CDN and storage routes', () => {
    const cases: ReadonlyArray<readonly [CapabilitySurface, string, string?, string?, string?]> = [
      ['http', '/api/v1/orders/:id', 'GET', 'getOrder'],
      ['http', '/api/v1/orders/batch', 'POST', 'batchOrders'],
      ['http', '/healthz'],
      ['sse', '/events/orders/:id', 'GET', 'streamOrders'],
      ['sse', '/api/v1/orders/feed', 'GET', '', 'text/event-stream'],
      ['graphql', '/graphql'],
      ['graphql', '/api/gql/', 'POST'],
      ['graphql', '/orders', 'QUERY'],
      ['graphql', '/api/orders', 'POST', 'resolver.order'],
      ['ws', '/orders', 'WS'],
      ['ws', '/realtime/payouts', 'GET'],
      ['webhook', '/api/webhooks/billing', 'POST'],
      ['async_job', '/api/v1/exports/orders', 'POST'],
      ['async_job', '/api/orders', 'POST', 'processJob'],
      ['idp', '/oauth/authorize'],
      ['cdn', '/assets/app.css'],
      ['storage', '/api/files/:id', 'GET'],
    ]
    for (const [expected, path, method, handler, bodyHint] of cases) {
      assert.equal(classifySurface(path, method, handler, bodyHint), expected, `${method ?? 'GET'} ${path} ${handler ?? ''}`)
    }
  })

  test('defaults to plain GET with no handler or body hint, and path matches are segment-anchored', () => {
    assert.equal(classifySurface('/api/v1/orders'), 'http')
    assert.equal(classifySurface('/api/v1/graphqlish'), 'http')
    assert.equal(classifySurface('/api/v1/wsx/orders'), 'http')
    assert.equal(classifySurface('/api/v1/webhooksettings'), 'http')
  })
})
