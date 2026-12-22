/**
 * QA 7632aaa04: ONE per-frame reducer (`decodeWsFrameOutcome`, `jsonrpc-ws.ts`) behind every WS / JSON-RPC entry point.
 *
 *  1. The same frame reads the same as a single reply, a multi-frame frame, a tuple member and a JSON-RPC batch item:
 *     a bare `{type:"pong"}` is chatter on every path, a top-level `ok:false` / `success:false` envelope fails on every
 *     path, and a JSON-RPC reply weighs only its `result` (HTTP and WS alike).
 *  2. Batch / multi-frame folds fail closed: a batch with an undecodable member stays JSON-RPC (never a REST fallback)
 *     and its reply is an `error`; a batch over the call bound is an `error`; a failed fold credits no sibling's data.
 *  3. Op ids come from one branded constructor: no wire token forges the `:` delimiter.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { jsonRpcCallMethods } from '../src/server/protocol/codecs/jsonrpc-ws.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
} from '../src/server/protocol/operation-ir.ts'

const ws = (frame: unknown) =>
  decodeProtocolRequest({
    method: 'WS',
    path: '/ws',
    headers: {},
    body: typeof frame === 'string' ? frame : JSON.stringify(frame),
  })
const rpc = (body: unknown, headers: Record<string, string> = {}) =>
  decodeProtocolRequest({
    method: 'POST',
    path: '/rpc',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  })
const reply = (req: ReturnType<typeof ws>, json: unknown, status = 200) =>
  decodeProtocolResponse(req, { status, headers: {}, body: JSON.stringify(json) })
const WS_REQ = ws({ type: 'subscribe', room: 'r1' })
const call = (method: string, id: number) => ({ jsonrpc: '2.0', id, method, params: { n: id } })

/** One frame read on every WS reply path: single, inside a multi-frame envelope, and as a tuple member. */
function everyPath(frame: Record<string, unknown>) {
  return {
    single: reply(WS_REQ, frame, 101),
    multi: reply(WS_REQ, { frames: [frame] }, 101),
    tuple: reply(WS_REQ, [null, 'r1', frame], 101),
  }
}

describe('one reducer: a frame reads the same on every entry point', () => {
  test('a bare control frame is chatter on every path (single replies used to read it as data)', () => {
    for (const frame of [{ type: 'pong' }, { type: 'next', payload: null }, { event: 'ack' }]) {
      for (const [path, d] of Object.entries(everyPath(frame))) {
        assert.equal(d.outcome, 'ok', `${path} ${JSON.stringify(frame)}`)
        assert.equal(d.hasSubstantiveData, false, `${path} ${JSON.stringify(frame)}`)
      }
    }
  })

  test('clean twin: a typed frame carrying data, and an untyped data record, are data on every path', () => {
    for (const frame of [
      { type: 'user', id: 7, email: 'a@example.test' },
      { type: 'next', payload: { data: { user: { id: 7 } } } },
      { id: 7, email: 'a@example.test' },
    ]) {
      for (const [path, d] of Object.entries(everyPath(frame))) {
        assert.equal(d.outcome, 'ok', `${path} ${JSON.stringify(frame)}`)
        assert.equal(d.hasSubstantiveData, true, `${path} ${JSON.stringify(frame)}`)
      }
    }
  })

  test('a top-level ok:false / success:false envelope fails on every path, never ok', () => {
    for (const frame of [
      { type: 'reply', success: false, code: 'FORBIDDEN', data: { id: 7 } },
      { ok: false, error: 'forbidden', payload: { id: 7 } },
    ]) {
      const paths = {
        ...everyPath(frame),
        batchItem: reply(rpc([call('a', 1)]), [{ jsonrpc: '2.0', id: 1, result: {}, ...frame }]),
      }
      for (const [path, d] of Object.entries(paths)) {
        assert.notEqual(d.outcome, 'ok', `${path} ${JSON.stringify(frame)}`)
        assert.equal(d.hasSubstantiveData, false, `${path} ${JSON.stringify(frame)}`)
      }
    }
  })

  test('a JSON-RPC reply weighs only its result, over HTTP and over WS alike', () => {
    const wsRpc = ws(call('get', 1))
    for (const [result, substantive] of [
      [null, false],
      [{ id: 7 }, true],
    ] as const) {
      const item = { jsonrpc: '2.0', id: 1, result }
      for (const d of [reply(rpc(call('get', 1)), item), reply(wsRpc, item, 101)]) {
        assert.equal(d.outcome, 'ok')
        assert.equal(d.hasSubstantiveData, substantive, JSON.stringify(item))
      }
    }
    const invalid = { jsonrpc: '2.0', id: 1, error: { code: -32601, message: 'no such method' } }
    assert.equal(reply(rpc(call('get', 1)), invalid).outcome, 'invalid')
    assert.equal(reply(wsRpc, invalid, 101).outcome, 'invalid')
  })
})

describe('folds fail closed', () => {
  test('a batch member error fails the batch and credits no sibling data', () => {
    const req = rpc([call('a', 1), call('b', 2)])
    const d = reply(req, [
      { jsonrpc: '2.0', id: 1, result: { secret: 'x' } },
      { jsonrpc: '2.0', id: 2, error: { code: 403, message: 'forbidden' } },
    ])
    assert.notEqual(d.outcome, 'ok')
    assert.equal(d.hasSubstantiveData, false)
    const multi = reply(
      WS_REQ,
      { frames: [{ type: 'data', payload: { id: 7 } }, { type: 'error' }] },
      101,
    )
    assert.equal(multi.outcome, 'error')
    assert.equal(multi.hasSubstantiveData, false)
  })

  test('partial decode: a batch with an undecodable member stays JSON-RPC and its reply is an error', () => {
    const req = rpc([call('a', 1), { id: 2, method: 'b' }])
    assert.equal(req.transport, 'jsonrpc')
    assert.equal(req.opId, 'jsonrpc:batch:a,+invalid')
    assert.deepEqual(req.subOperations, ['jsonrpc:a', 'jsonrpc:+invalid'])
    assert.equal(jsonRpcCallMethods(req.subOperations!), null)
    const d = reply(req, [{ jsonrpc: '2.0', id: 1, result: { id: 7 } }])
    assert.equal(d.transport, 'jsonrpc')
    assert.equal(d.outcome, 'error')
    assert.equal(d.hasSubstantiveData, false)
    // Clean twin: no framed member at all is still a REST body.
    assert.equal(rpc([{ id: 1, method: 'a' }]).transport, 'rest')
  })

  test('overflow: a batch over the call bound is an error even when every decoded reply is ok', () => {
    const calls = Array.from({ length: 33 }, (_, i) => call('a', i))
    const req = rpc(calls)
    assert.equal(req.transport, 'jsonrpc')
    assert.match(req.opId, /,\+overflow:33$/)
    const ok = calls.map(c => ({ jsonrpc: '2.0', id: c.id, result: { id: c.id } }))
    const d = reply(req, ok)
    assert.equal(d.outcome, 'error')
    assert.equal(d.hasSubstantiveData, false)
    // A member past the bound that does not decode can never be credited either.
    assert.equal(rpc([...calls.slice(0, 32), { id: 99 }]).opId.endsWith(',+overflow:33'), true)
    // Clean twin: exactly at the bound the batch is ok.
    const at = calls.slice(0, 32)
    assert.equal(reply(rpc(at), ok.slice(0, 32)).outcome, 'ok')
  })
})

describe('branded op ids: no wire token forges the `:` delimiter', () => {
  test('a single method `batch:a` never aliases the batch [a]', () => {
    const single = rpc(call('batch:a', 1))
    const batch = rpc([call('a', 1)])
    assert.equal(single.opId, 'jsonrpc:batch\\:a')
    assert.equal(batch.opId, 'jsonrpc:batch:a')
    assert.notEqual(single.operationKey, batch.operationKey)
    assert.deepEqual(jsonRpcCallMethods([single.opId]), ['batch:a'])
    assert.equal(jsonRpcCallMethods([batch.opId]), null)
  })

  test('a frame typed `jsonrpc:a` never aliases the JSON-RPC call `a` over WS', () => {
    const typed = ws({ type: 'jsonrpc:a' })
    const sio = ws('42["jsonrpc:a"]')
    const call1 = ws(call('a', 1))
    assert.equal(call1.opId, 'msg:jsonrpc:a')
    assert.equal(typed.opId, 'msg:jsonrpc\\:a')
    assert.notEqual(typed.operationKey, call1.operationKey)
    assert.notEqual(sio.operationKey, call1.operationKey)
  })

  test('Socket.IO namespace and event never trade a `:`', () => {
    assert.notEqual(ws('42/a:b,["c"]').opId, ws('42/a,["b:c"]').opId)
    assert.equal(ws('42/ops,["evt",1]').opId, 'msg:/ops:evt')
  })

  test('clean twin: colon-free tokens keep their spelling', () => {
    assert.equal(rpc(call('chat.send', 1)).opId, 'jsonrpc:chat.send')
    assert.equal(rpc([call('a', 1), call('b', 2)]).opId, 'jsonrpc:batch:a,b')
    assert.equal(ws({ type: 'subscribe' }).opId, 'msg:subscribe')
    assert.deepEqual(jsonRpcCallMethods(['jsonrpc:a.b', 'jsonrpc:c']), ['a.b', 'c'])
  })
})
