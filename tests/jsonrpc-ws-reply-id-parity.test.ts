/**
 * P1 proof (split-brain): a JSON-RPC call / batch over WS must reconcile reply ids against request ids exactly as the
 * same exchange over HTTP does (`guardBatchArity`). A short or id-mismatched reply never reads `ok` over WS where the
 * identical HTTP exchange is `error`. Clean twin: a fully answered, id-matched reply stays `ok` on both transports.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  decodeRequestArgsMeta,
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
const rpcIds = (req: ReturnType<typeof ws>) =>
  req.transport === 'ws' && req.framing.kind === 'jsonrpc_ws'
    ? req.framing.calls.map(c => c.rpcIdKey)
    : null
const reply = (req: ReturnType<typeof ws>, json: unknown, status = 200) =>
  decodeProtocolResponse(req, { status, headers: {}, body: JSON.stringify(json) })

const call = (method: string, id: number) => ({ jsonrpc: '2.0', id, method })
const answer = (id: number) => ({ jsonrpc: '2.0', id, result: { name: 'acme', owner: 'tenant-a' } })

describe('JSON-RPC reply ids reconcile over WS exactly as over HTTP', () => {
  test('setup: the WS batch decodes as a ws JSON-RPC batch carrying both request ids', () => {
    const req = ws([call('a', 1), call('b', 2)])
    assert.equal(req.transport, 'ws')
    assert.equal(req.opId, 'msg:jsonrpc:batch:a,b')
    assert.deepEqual(rpcIds(req), ['1', '2'])
  })

  test('a short batch reply (call b unanswered) is error over HTTP and over WS', () => {
    const batch = [call('a', 1), call('b', 2)]
    const short = [answer(1)]
    assert.equal(reply(http(batch), short).outcome, 'error')
    assert.equal(
      reply(ws(batch), short, 101).outcome,
      'error',
      'WS short batch reply must not read ok',
    )
  })

  test('a single call answered with a foreign id is error over HTTP and over WS', () => {
    const foreign = answer(2)
    assert.equal(reply(http(call('a', 1)), foreign).outcome, 'error')
    assert.equal(
      reply(ws(call('a', 1)), foreign, 101).outcome,
      'error',
      'WS foreign-id reply must not read ok',
    )
  })

  test('clean twin: a fully answered, id-matched reply stays ok on both transports', () => {
    const batch = [call('a', 1), call('b', 2)]
    const full = [answer(1), answer(2)]
    assert.equal(reply(http(batch), full).outcome, 'ok')
    assert.equal(reply(ws(batch), full, 101).outcome, 'ok')
    assert.equal(reply(http(call('a', 1)), answer(1)).outcome, 'ok')
    assert.equal(reply(ws(call('a', 1)), answer(1), 101).outcome, 'ok')
  })
})

describe('c60-ba7be991d9: the one reply-id rule covers every WS JSON-RPC shape', () => {
  const frames = (...f: unknown[]) => ({ frames: f })

  test('a conversation carrying a JSON-RPC call reconciles its reply ids; id-less chatter and pushes answer nothing', () => {
    const conv = ws(frames(call('a', 1), { type: 'ping' }))
    assert.deepEqual(rpcIds(conv), ['1'])
    const push = { jsonrpc: '2.0', id: 1, method: 'notify' }
    assert.equal(reply(conv, frames({ type: 'pong' }, answer(1)), 101).outcome, 'ok')
    assert.equal(reply(conv, frames({ type: 'pong' }, answer(2)), 101).outcome, 'error')
    assert.equal(reply(conv, frames(push, { type: 'pong' }), 101).outcome, 'error')
    assert.equal(reply(ws(call('a', 1)), frames(push, answer(1)), 101).outcome, 'ok')
  })

  test('an id-carrying call with no reply frame is unanswered; a notification needs none', () => {
    const empty = { status: 101, headers: {}, body: '' }
    assert.equal(decodeProtocolResponse(ws(call('a', 1)), empty).outcome, 'error')
    const note = ws({ jsonrpc: '2.0', method: 'a' })
    assert.equal(decodeProtocolResponse(note, empty).outcome, 'ok')
  })

  test('an id-less refusal keeps its denial on both transports; the failure keeps hasSubstantiveData', () => {
    const refusal = { error: { code: 'UNAUTHORIZED', message: 'login required' } }
    assert.equal(reply(http(call('a', 1)), refusal, 401).outcome, 'denied')
    assert.equal(reply(ws(call('a', 1)), refusal, 403).outcome, 'denied')
    const foreign = reply(ws(call('a', 1)), answer(2), 101)
    assert.equal(foreign.outcome, 'error')
    assert.equal(foreign.hasSubstantiveData, true)
  })
})

describe('c60-ba7be991d9 item 2: WS JSON-RPC argument metadata fails closed exactly as over HTTP', () => {
  const meta = (method: string, path: string, frame: unknown) => {
    const req = { method, path, headers: {}, body: JSON.stringify(frame) }
    return decodeRequestArgsMeta(req, decodeProtocolRequest(req)).decodeSucceeded
  }
  const withParams = (params: unknown) => ({ jsonrpc: '2.0', id: 1, method: 'a', params })
  const overflow = withParams(Array.from({ length: 40 }, (_, i) => i))

  test('positional params past the decoder bound, or scalar params, never read as a full decode', () => {
    for (const body of [overflow, withParams('x')]) {
      assert.equal(meta('POST', '/rpc', body), false)
      assert.equal(meta('WS', '/ws', body), false)
      assert.equal(meta('WS', '/ws', { frames: [body, { type: 'ping' }] }), false)
    }
  })

  test('clean twin: in-bound params decode on both transports', () => {
    for (const body of [withParams({ id: 7 }), withParams([7]), withParams(undefined)]) {
      assert.equal(meta('POST', '/rpc', body), true)
      assert.equal(meta('WS', '/ws', body), true)
      assert.equal(meta('WS', '/ws', { frames: [body, { type: 'ping' }] }), true)
    }
  })
})
