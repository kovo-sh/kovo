/**
 * SL2-12 non-AuthZ `ctx.prove.*` carrier contracts (< 1s, hermetic, zero LLM):
 *   - a placeholder in a query key is never lifted into a template carrier (rendering only rewrites values);
 *   - tRPC is recognized by wire shape on custom mounts while clean REST twins stay REST (F5).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  decodeProtocolRequest,
  decodeProtocolResponse,
} from '../src/server/protocol/operation-ir.ts'
import { liftTemplateCarriers } from '../src/server/verify/inline/arm-request-document.ts'

describe('SL2-12-F2/F4 template carriers are lifted from values only', () => {
  test('a placeholder in a query key is never lifted (rendering only rewrites values)', () => {
    const args = { control: '/x?{{delayToken}}' }
    assert.equal(liftTemplateCarriers(args), args)
  })
})

describe('SL2-12-F5 tRPC by wire shape on custom mounts (clean REST twins stay REST)', () => {
  const sj = encodeURIComponent(JSON.stringify({ json: { id: 7 } }))
  const batch = encodeURIComponent(JSON.stringify({ 0: { id: 7 } }))
  test('request shape: SuperJSON GET input and index-keyed batches decode as tRPC', () => {
    assert.equal(
      decodeProtocolRequest({ method: 'GET', path: `/rpc/items.byId?input=${sj}` }).transport,
      'trpc',
    )
    assert.equal(
      decodeProtocolRequest({ method: 'GET', path: `/x/items.byId?batch=1&input=${batch}` })
        .transport,
      'trpc',
    )
    assert.equal(
      decodeProtocolRequest({ method: 'POST', path: '/x/items.add?batch=1', body: '{"0":{"n":1}}' })
        .transport,
      'trpc',
    )
  })
  test('clean REST twins stay REST', () => {
    assert.equal(
      decodeProtocolRequest({ method: 'GET', path: '/api/search?input=hello' }).transport,
      'rest',
    )
    assert.equal(
      decodeProtocolRequest({ method: 'GET', path: `/api/search?input=${sj}&page=2` }).transport,
      'rest',
    )
    assert.equal(
      decodeProtocolRequest({ method: 'GET', path: '/api/items?batch=1' }).transport,
      'rest',
    )
    const restRes = decodeProtocolResponse(
      { method: 'GET', path: '/api/items?page=1' },
      { status: 200, body: '{"result":{"data":{"id":1}}}' },
    )
    assert.equal(restRes.transport, 'rest')
  })
  test('response envelope settles an `input` request on a custom mount (200 error envelope is never ok)', () => {
    const req = { method: 'GET', path: `/rpc/items.byId?input=${encodeURIComponent('{"id":7}')}` }
    assert.equal(decodeProtocolRequest(req).transport, 'rest')
    const denied = decodeProtocolResponse(req, {
      status: 200,
      body: '[{"error":{"json":{"data":{"code":"UNAUTHORIZED"}}}}]',
    })
    assert.equal(denied.transport, 'trpc')
    assert.equal(denied.outcome, 'denied')
    const ok = decodeProtocolResponse(req, { status: 200, body: '{"result":{"data":{"id":7}}}' })
    assert.equal(ok.transport, 'trpc')
    assert.equal(ok.outcome, 'ok')
  })
  test('R3-05: a non-2xx answer keeps REST status semantics (auth redirect stays denied)', () => {
    const req = { method: 'GET', path: `/rpc/items.byId?input=${encodeURIComponent('{"id":7}')}` }
    const body = '{"result":{"data":{"id":7}}}'
    const redirect = decodeProtocolResponse(req, {
      status: 302,
      headers: { location: '/login' },
      body,
    })
    assert.equal(redirect.transport, 'rest')
    assert.equal(redirect.outcome, 'denied')
    const forbidden = decodeProtocolResponse(req, { status: 403, body })
    assert.equal(forbidden.transport, 'rest')
    assert.equal(forbidden.hasSubstantiveData, false)
  })
})
