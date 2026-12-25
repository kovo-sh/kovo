/**
 * QA 7632aaa04: ONE per-frame reducer (`decodeWsFrameOutcome`, `codecs/ws.ts`) behind every WS / JSON-RPC entry point.
 *
 *  1. The same frame reads the same as a single reply, a multi-frame frame, a tuple member and a JSON-RPC batch item:
 *     a bare `{type:"pong"}` is chatter on every path, a top-level `ok:false` / `success:false` envelope fails on every
 *     path, and a JSON-RPC reply weighs only its `result` (HTTP and WS alike).
 *  2. Batch / multi-frame folds fail closed: a batch with an undecodable member stays JSON-RPC (never a REST fallback)
 *     and its reply is an `error`; a batch over the call bound is an `error`; a failed fold credits no success (a served
 *     JSON-RPC batch item stays veto substance, c60-0a80a4e2f2; a failed WS tuple or conversation fold carries none).
 *  3. Op ids come from one branded constructor: no wire token forges the `:` delimiter.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { operationCallIds, operationIsBatch } from '../src/server/protocol/operation-calls.ts'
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
/** The method of every decoded JSON-RPC call (`null` = an undecodable member), read off the closed union. */
const methodsOf = (req: ReturnType<typeof rpc>): readonly (string | null)[] => {
  assert.equal(req.transport, 'jsonrpc')
  return req.transport === 'jsonrpc'
    ? req.calls.map(c => (c.kind === 'call' ? c.method : null))
    : []
}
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
    assert.equal(d.hasSubstantiveData, true) // c60-0a80a4e2f2: veto substance, never ok credit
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
    assert.equal(operationIsBatch(req), true)
    assert.deepEqual(operationCallIds(req), ['jsonrpc:a', 'jsonrpc:+invalid'])
    assert.deepEqual(methodsOf(req), ['a', null])
    const d = reply(req, [{ jsonrpc: '2.0', id: 1, result: { id: 7 } }])
    assert.equal(d.transport, 'jsonrpc')
    assert.equal(d.outcome, 'error')
    assert.equal(d.hasSubstantiveData, true) // served item: veto substance only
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
    assert.equal(d.hasSubstantiveData, true) // served items: veto substance only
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
    assert.deepEqual(methodsOf(single), ['batch:a'])
    assert.deepEqual(methodsOf(batch), ['a'])
    assert.deepEqual([operationIsBatch(single), operationIsBatch(batch)], [false, true])
    assert.deepEqual(operationCallIds(single), [single.opId])
    assert.deepEqual(operationCallIds(batch), ['jsonrpc:a'])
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
    assert.deepEqual(methodsOf(rpc([call('a.b', 1), call('c', 2)])), ['a.b', 'c'])
  })
})

describe('c60-5029b44728 item 1: a mixed / refused JSON-RPC batch fails closed over HTTP and WS alike', () => {
  const answered = { jsonrpc: '2.0', id: 1, result: { secret: 'x' } }
  test('a refused WS batch (`+invalid` / `+overflow`) never reads ok, whatever its reply', () => {
    const invalid = ws([call('a', 1), { id: 2, method: 'b' }])
    assert.equal(invalid.opId, 'msg:jsonrpc:batch:a,+invalid')
    const over = ws(Array.from({ length: 33 }, (_, i) => call('a', i)))
    for (const req of [invalid, over]) {
      for (const body of [[answered], answered, { frames: [answered] }]) {
        const d = reply(req, body, 101)
        assert.equal(d.outcome, 'error', `${req.opId} ${JSON.stringify(body)}`)
        assert.equal(d.hasSubstantiveData, true) // served item: veto substance only
      }
      const empty = decodeProtocolResponse(req, { status: 101, headers: {}, body: '' })
      assert.equal(empty.outcome, 'error')
    }
    // Inside a multi-frame conversation the refused batch frame still fails the reply closed.
    const conv = ws({
      frames: [{ type: 'auth', token: 't' }, [call('a', 1), { id: 2, method: 'b' }]],
    })
    assert.equal(reply(conv, { frames: [{ type: 'ok' }, [answered]] }, 101).outcome, 'error')
  })

  test('a WS batch reply array reads item by item exactly as over HTTP (no scalar member is chatter)', () => {
    const wsReq = ws([call('a', 1), call('b', 2)])
    const httpReq = rpc([call('a', 1), call('b', 2)])
    for (const second of [
      null,
      'x',
      7,
      { jsonrpc: '2.0', id: 2 },
      { jsonrpc: '2.0', id: 2, error: false },
    ]) {
      const body = [answered, second]
      for (const d of [reply(wsReq, body, 101), reply(httpReq, body)]) {
        assert.equal(d.outcome, 'error', JSON.stringify(second))
        assert.equal(d.hasSubstantiveData, true, JSON.stringify(second)) // veto substance
      }
    }
    // A partial error + partial result item, and a mixed result / denial batch, never read ok.
    const partial = [{ ...answered, error: { code: 403, message: 'forbidden' } }]
    assert.notEqual(reply(rpc(call('a', 1)), partial[0]).outcome, 'ok')
    const mixed = [answered, { jsonrpc: '2.0', id: 2, error: { code: 403, message: 'forbidden' } }]
    assert.equal(reply(wsReq, mixed, 101).outcome, 'denied')
    assert.equal(reply(wsReq, mixed, 101).hasSubstantiveData, true)
    // Clean twin: a fully answered batch is ok with data on both transports.
    const ok = [answered, { jsonrpc: '2.0', id: 2, result: { id: 2 } }]
    for (const d of [reply(wsReq, ok, 101), reply(httpReq, ok)]) {
      assert.equal(d.outcome, 'ok')
      assert.equal(d.hasSubstantiveData, true)
    }
  })
})

describe('c60-5029b44728 item 2: control frames never masquerade as reply data', () => {
  const wsRpc = ws(call('get', 1))
  test('a server-pushed JSON-RPC request / notification is chatter, never the reply data', () => {
    const push = { jsonrpc: '2.0', method: 'push', params: { secret: 'x' } }
    const d = reply(wsRpc, { frames: [push, { jsonrpc: '2.0', id: 1, result: null }] }, 101)
    assert.equal(d.outcome, 'ok')
    assert.equal(d.hasSubstantiveData, false)
    assert.equal(reply(wsRpc, push, 101).hasSubstantiveData, false)
    // Clean twin: the reply's own result is data.
    const real = reply(wsRpc, { frames: [push, { jsonrpc: '2.0', id: 1, result: { id: 7 } }] }, 101)
    assert.equal(real.outcome, 'ok')
    assert.equal(real.hasSubstantiveData, true)
  })

  test('an ack carrying only its outcome flag is chatter on every path', () => {
    for (const frame of [
      { type: 'subscribed', ok: true },
      { type: 'pong', success: true },
      { event: 'ack', error: null },
    ]) {
      for (const [path, d] of Object.entries(everyPath(frame))) {
        assert.equal(d.outcome, 'ok', `${path} ${JSON.stringify(frame)}`)
        assert.equal(d.hasSubstantiveData, false, `${path} ${JSON.stringify(frame)}`)
      }
    }
    // Clean twin: an ack that also carries a record field is data.
    for (const d of Object.values(everyPath({ type: 'subscribed', ok: true, id: 7 })))
      assert.equal(d.hasSubstantiveData, true)
  })

  test('an Engine.IO ping / pong text frame never reads as an ok data reply', () => {
    for (const text of ['2', '3', '2\n3']) {
      const d = decodeProtocolResponse(WS_REQ, { status: 101, headers: {}, body: text })
      assert.notEqual(d.hasSubstantiveData, true, text)
    }
  })
})

describe('c60-5029b44728 item 3: literal `error: false` is no error, and never data', () => {
  test('a JSON-RPC reply with only `error: false` answers nothing: error over HTTP and WS', () => {
    const item = { jsonrpc: '2.0', id: 1, error: false }
    for (const d of [reply(rpc(call('a', 1)), item), reply(ws(call('a', 1)), item, 101)]) {
      assert.equal(d.outcome, 'error')
      assert.equal(d.hasSubstantiveData, false)
    }
  })

  test('`error: false` beside a result / data member is a success shape', () => {
    const item = { jsonrpc: '2.0', id: 1, result: { id: 7 }, error: false }
    for (const d of [reply(rpc(call('a', 1)), item), reply(ws(call('a', 1)), item, 101)]) {
      assert.equal(d.outcome, 'ok')
      assert.equal(d.hasSubstantiveData, true)
    }
    for (const [path, d] of Object.entries(
      everyPath({ type: 'reply', error: false, data: { id: 7 } }),
    )) {
      assert.equal(d.outcome, 'ok', path)
      assert.equal(d.hasSubstantiveData, true, path)
    }
    // A bare `{type, error:false}` ack carries no data on any path.
    for (const [path, d] of Object.entries(everyPath({ type: 'reply', error: false }))) {
      assert.equal(d.outcome, 'ok', path)
      assert.equal(d.hasSubstantiveData, false, path)
    }
  })

  test('fail closed: every other error value signals an error', () => {
    for (const error of [0, '', {}, true, 'forbidden']) {
      const item = { jsonrpc: '2.0', id: 1, result: { id: 7 }, error }
      assert.notEqual(reply(rpc(call('a', 1)), item).outcome, 'ok', JSON.stringify(error))
      assert.notEqual(reply(ws(call('a', 1)), item, 101).outcome, 'ok', JSON.stringify(error))
    }
  })
})

describe('c60-5029b44728 item 4: Socket.IO frames parse through the one packet grammar', () => {
  test('a namespace of any admitted length or with `[` keeps its own op id (never the opaque `msg:unknown`)', () => {
    const long = `/${'n'.repeat(100)}`
    assert.equal(ws(`42${long},["evt"]`).opId, `msg:${long}:evt`)
    assert.equal(ws('42/a[b,["evt"]').opId, 'msg:/a[b:evt')
    assert.notEqual(ws(`42/${'m'.repeat(100)},["evt"]`).opId, ws(`42${long},["evt"]`).opId)
  })

  test('the ack id and a namespace query are no identity; the root namespace is no namespace', () => {
    assert.equal(ws('42/ops,7["evt",1]').opId, 'msg:/ops:evt')
    assert.equal(ws('42/ops?x=1,["evt",1]').opId, 'msg:/ops:evt')
    assert.equal(ws('42/,["evt"]').opId, ws('42["evt"]').opId)
  })

  test('fail closed: malformed framing stays opaque', () => {
    for (const text of [
      '42/a,["e"]x',
      '42/a',
      '42/a b,["e"]',
      `42/a,${'1'.repeat(17)}["e"]`,
      '451-["e",{}]',
    ])
      assert.equal(ws(text).opId, 'msg:unknown', text)
  })

  test('escaped `\\` / `:` in a namespace never trade with the event', () => {
    assert.notEqual(ws('42/a\\:b,["c"]').opId, ws('42/a\\,["b:c"]').opId)
    assert.notEqual(ws('42/a:b,["c"]').opId, ws('42/a,["b:c"]').opId)
  })
})
