/**
 * P1 proof candidate 9 (`refusal-erased-by-id-reconcile`): JSON-RPC 2.0 replies with `"id": null` when the server
 * cannot read the request id (Parse error / Invalid Request), and pre-dispatch auth middleware commonly does the
 * same. `id: null` is the spec's id-less form, so such a refusal must keep its decode (`denied` / `invalid`) exactly
 * like a bare id-less refusal does, on HTTP and WS. Clean twins: an id-less refusal keeps `denied`; an `ok` reply
 * with `id: null` (cannot answer call id 1) still fails closed as `error`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
} from '../src/server/protocol/operation-ir.ts'

const ws = (frame: unknown) =>
  decodeProtocolRequest({ method: 'WS', path: '/ws', headers: {}, body: JSON.stringify(frame) })
const http = (body: unknown) =>
  decodeProtocolRequest({
    method: 'POST',
    path: '/rpc',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
const reply = (req: ReturnType<typeof ws>, json: unknown, status: number) =>
  decodeProtocolResponse(req, { status, headers: {}, body: JSON.stringify(json) })

const probe = { jsonrpc: '2.0', method: 'account.get', params: { id: 7 }, id: 1 }
const forbiddenNullId = { jsonrpc: '2.0', error: { code: -32001, message: 'Forbidden' }, id: null }
const invalidNullId = {
  jsonrpc: '2.0',
  error: { code: -32600, message: 'Invalid Request' },
  id: null,
}

describe('JSON-RPC id:null refusal keeps its decode through reply-id reconciliation', () => {
  test('HTTP 403 + id:null refusal reads denied (HTTP status), not error', () => {
    const d = reply(http(probe), forbiddenNullId, 403)
    assert.equal(d.outcome, 'denied')
    assert.deepEqual(d.outcome === 'denied' ? d.denial : undefined, {
      kind: 'forbidden',
      basis: 'http_status',
    })
  })

  test('WS 403 + id:null refusal reads denied, not error', () => {
    assert.equal(reply(ws(probe), forbiddenNullId, 403).outcome, 'denied')
  })

  test('HTTP 200 + -32600 id:null reply reads invalid, not error', () => {
    assert.equal(reply(http(probe), invalidNullId, 200).outcome, 'invalid')
  })

  test('clean twin: the id-less form of the same refusal reads denied today', () => {
    const { id: _drop, ...idLess } = forbiddenNullId
    assert.equal(reply(http(probe), idLess, 403).outcome, 'denied')
  })

  test('clean twin: an ok result with id:null never answers call id 1 (stays error)', () => {
    const okNull = { jsonrpc: '2.0', result: { owner: 'tenant-b' }, id: null }
    assert.equal(reply(http(probe), okNull, 200).outcome, 'error')
    assert.equal(reply(ws(probe), okNull, 101).outcome, 'error')
  })
})
