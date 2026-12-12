/**
 * BH-SOCKETIO-EIO-HANDSHAKE-GUARD: an `EIO=` query parameter alone never turns an ordinary route into an Engine.IO
 * handshake. Engine.IO servers reject a request without `transport` (`UNKNOWN_TRANSPORT`), so the Socket.IO codec
 * requires both `EIO=3|4` and `transport=polling|websocket`; genuine handshakes on any mount path keep decoding.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'

const OPEN_PACKET =
  '0{"sid":"sidH1","upgrades":["websocket"],"pingInterval":25000,"pingTimeout":20000}'

describe('Socket.IO codec: EIO query handshake guard', () => {
  test('a REST GET carrying only an EIO query keeps REST transport, key, and query args', () => {
    const req: ProtocolRequestInput = { method: 'GET', path: '/api/orders?EIO=4&status=open' }
    const decoded = decodeProtocolRequest(req)
    assert.equal(decoded.transport, 'rest')
    assert.equal(decoded.operationKey, 'GET /api/orders')
    assert.notEqual(decoded.opId, 'engineio:handshake')
    const queryArgs = decoded.argSlots.filter(s => s.location === 'query').map(s => s.name)
    assert.ok(queryArgs.includes('status'), `query args survive: ${queryArgs.join(',')}`)

    const res = decodeProtocolResponse(req, {
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ orders: [{ id: 'ord_1', total: 12 }] }),
    })
    assert.equal(res.outcome, 'ok')
    assert.equal(res.hasSubstantiveData, true)
  })

  test('EIO without transport stays REST for v3, v4, and on the /socket.io/ mount; POST with a JSON body too', () => {
    for (const path of ['/api/orders?EIO=3', '/socket.io/?EIO=4', '/realtime/?EIO=4&sid=s1']) {
      assert.equal(decodeProtocolRequest({ method: 'GET', path }).transport, 'rest', path)
    }
    const post = decodeProtocolRequest({
      method: 'POST',
      path: '/api/orders?EIO=4',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ item: 'x' }),
    })
    assert.equal(post.transport, 'rest')
    assert.notEqual(post.opId, 'engineio:malformed')
  })

  test('a genuine polling handshake still decodes on the default and custom mount paths (v4 and v3 framing)', () => {
    for (const mount of ['/socket.io/', '/ws/socket.io/', '/realtime/']) {
      const req: ProtocolRequestInput = {
        method: 'GET',
        path: `${mount}?EIO=4&transport=polling&t=hs`,
      }
      const decoded = decodeProtocolRequest(req)
      assert.equal(decoded.transport, 'socketio', mount)
      assert.equal(decoded.opId, 'engineio:handshake', mount)
      assert.equal(decoded.isReadOperation, true, mount)
      const res = decodeProtocolResponse(req, { status: 200, body: OPEN_PACKET })
      assert.equal(res.outcome, 'ok', mount)
    }
    const v3: ProtocolRequestInput = { method: 'GET', path: '/realtime/?EIO=3&transport=polling' }
    assert.equal(decodeProtocolRequest(v3).opId, 'engineio:handshake')
    assert.equal(
      decodeProtocolResponse(v3, { status: 200, body: `${OPEN_PACKET.length}:${OPEN_PACKET}` })
        .outcome,
      'ok',
    )
    const poll = decodeProtocolRequest({
      method: 'GET',
      path: '/realtime/?EIO=4&transport=polling&sid=sidH1',
    })
    assert.equal(poll.opId, 'engineio:poll')
  })

  test('WebSocket exchanges on the /socket.io/ mount still decode without a transport query', () => {
    assert.equal(
      decodeProtocolRequest({ method: 'WS', path: '/socket.io/?EIO=4', body: '42["x"]' }).transport,
      'socketio',
    )
    assert.equal(
      decodeProtocolRequest({
        method: 'WS',
        path: '/realtime/?EIO=4&transport=websocket',
        body: '42["x"]',
      }).transport,
      'socketio',
    )
  })
})
