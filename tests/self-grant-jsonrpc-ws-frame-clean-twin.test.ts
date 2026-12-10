/**
 * Deep Audit R2 clean-twin counterexample pins (L01 P0-3, L04 P0-1, L04 P0-2). Defensive QA framing, pure, in-process:
 *
 * 1. Cross-tenant self-grant guard: every RFC 9110 non-replay-safe method (`PATCH`, `DELETE`, ...) is guarded and the
 *    body is read through the canonical `extractWireLeaves` grammar (multipart / nested JSON), while replay-safe reads,
 *    own-tenant identities, and prose mentions stay unrefused (clean twin).
 * 2. JSON-RPC codec: a body-carried JSON-RPC call is never a read (no method-name verb guessing, no `GET` carrier
 *    credit) and JSON-RPC needs explicit framing (`jsonrpc: "2.0"` or a declared `application/json-rpc` media type) —
 *    a REST `PUT` whose body carries `id` / `method` members is a plain REST write and never a readback.
 * 3. Multi-frame WebSocket: the ONE `{ frames: [...] }` encoding (`encodeWsFramesJson`, the `kovo.ws` recorder's
 *    producer) decodes per frame — real sub-operation ids and a refused-subscription error frame survive instead of
 *    collapsing to `WS /ws#msg:unknown` / `ok`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import { encodeWsFramesJson } from '../src/server/protocol/index.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
} from '../src/server/protocol/operation-ir.ts'
import {
  buildSelfGrantGuardIndex,
  CrossTenantSelfGrantBlocked,
  assertNoCrossTenantSelfGrant,
  detectCrossTenantSelfGrant,
} from '../src/server/verify/cross-tenant-self-grant-guard.ts'

describe('DA2 L01 P0-3: self-grant guard covers every non-replay-safe method and canonical body leaves', () => {
  const index = buildSelfGrantGuardIndex([
    { handle: 'tenant_a_owner', tenantId: 'tenant-a', email: 'ann@tenant-a.test' },
    { handle: 'tenant_a_member', tenantId: 'tenant-a', email: 'amy@tenant-a.test' },
    { handle: 'tenant_b_owner', tenantId: 'tenant-b', email: 'ben@tenant-b.test' },
  ])
  const boundary = 'kovo-da2-boundary'
  const multipart = (value: string): string =>
    [
      `--${boundary}`,
      'Content-Disposition: form-data; name="team"',
      '',
      'core',
      `--${boundary}`,
      'Content-Disposition: form-data; name="member"',
      '',
      value,
      `--${boundary}--`,
      '',
    ].join('\r\n')
  const send = (method: string, bodyText: string, url = '/api/teams/7/members') =>
    detectCrossTenantSelfGrant(index, { personaHandle: 'tenant_a_owner', method, url, bodyText })

  test('vulnerable: PATCH / DELETE / multipart / nested JSON naming a foreign persona are refused pre-egress', () => {
    for (const method of ['PATCH', 'DELETE', 'POST', 'PUT', 'PROPPATCH']) {
      const hit = send(method, multipart('ben@tenant-b.test'))
      assert.equal(hit?.granteeHandle, 'tenant_b_owner', method)
      assert.equal(hit?.grantorTenant, 'tenant-a', method)
    }
    const nested = JSON.stringify({
      grant: { members: [{ profile: { login: 'tenant_b_owner' } }] },
    })
    assert.equal(send('PATCH', nested)?.granteeTenant, 'tenant-b')
    assert.equal(
      send('PATCH', '{}', '/api/teams/7/members/tenant_b_owner')?.granteeHandle,
      'tenant_b_owner',
    )
    assert.throws(
      () =>
        assertNoCrossTenantSelfGrant(index, {
          personaHandle: 'tenant_a_owner',
          method: 'PATCH',
          url: '/api/teams/7',
          bodyText: multipart('tenant_b_owner'),
        }),
      CrossTenantSelfGrantBlocked,
    )
  })

  test('clean twin: replay-safe reads, own-tenant identities, and prose mentions are never refused', () => {
    for (const method of ['GET', 'HEAD', 'OPTIONS'])
      assert.equal(send(method, multipart('ben@tenant-b.test')), null, method)
    assert.equal(send('PATCH', multipart('amy@tenant-a.test')), null)
    assert.equal(send('DELETE', multipart('please ping ben@tenant-b.test later')), null)
    assert.equal(send('DELETE', '', '/api/teams/7/members/tenant_b_owner'), null)
  })
})

describe('DA2 L04 P0-1: JSON-RPC read-ness is the HTTP method, framing must be explicit', () => {
  const webhookPut = {
    origin: 'https://app.example.test',
    method: 'PUT',
    path: '/api/webhooks/42',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ id: 42, method: 'get', params: {} }),
  }

  test('vulnerable shape: a REST PUT carrying id/method members is a REST write, never a readback', () => {
    for (const body of [webhookPut.body, JSON.stringify({ id: 42, method: 'get' })]) {
      const d = decodeProtocolRequest({ ...webhookPut, body })
      assert.equal(d.transport, 'rest')
      assert.equal(d.isReadOperation, false)
      assert.equal(d.operationKey, 'PUT /api/webhooks/:id')
    }
    const ex: RawFactExchangeInput = {
      exchangeId: 'webhook-put',
      seq: 1,
      origin: webhookPut.origin,
      method: 'PUT',
      pathAndQuery: webhookPut.path,
      actorPersona: 'tenant-a:member',
      tenant: 'tenant-a',
      requestHeaders: { 'content-type': 'application/json', authorization: 'Bearer da2-rpc-a' },
      requestJson: { id: 42, method: 'get', params: {} },
      status: 200,
      responseJson: { id: 42, method: 'get', url: 'https://hooks.example.test/a' },
    }
    const graph = buildEvidenceFactGraph({ exchanges: [ex] })
    assert.deepEqual(
      graph.interveningMutations.map(m => m.exchangeId),
      ['webhook-put'],
    )
    assert.equal(graph.readbacks.length, 0)
  })

  test('clean twin: explicit JSON-RPC framing still decodes; a body-carried call never reads', () => {
    const rpc = (method: string, body: unknown, contentType = 'application/json') =>
      decodeProtocolRequest({
        origin: 'https://app.example.test',
        method,
        path: '/rpc',
        headers: { 'content-type': contentType },
        body: JSON.stringify(body),
      })
    const framed = { jsonrpc: '2.0', id: 1, method: 'getUser', params: { id: 'u1' } }
    assert.equal(rpc('POST', framed).operationKey, 'POST /rpc#jsonrpc:getUser')
    assert.equal(rpc('POST', framed).isReadOperation, false)
    assert.equal(rpc('PUT', framed).isReadOperation, false)
    assert.equal(rpc('GET', framed).isReadOperation, false)
    const v1 = rpc(
      'POST',
      { id: 1, method: 'get', params: [] },
      'application/json-rpc; charset=utf-8',
    )
    assert.equal(v1.transport, 'jsonrpc')
    assert.equal(v1.isReadOperation, false)
    assert.equal(rpc('POST', { id: 1, method: 'get', params: [] }).transport, 'rest')
  })
})

describe('DA2 L04 P0-2: multi-frame WebSocket conversations decode per frame', () => {
  const sent = [
    JSON.stringify({ type: 'connection_init', payload: {} }),
    JSON.stringify({
      id: '1',
      type: 'subscribe',
      payload: { query: 'subscription OnOrder { orderUpdated { id } }' },
    }),
  ]
  const ack = JSON.stringify({ type: 'connection_ack' })
  const refused = JSON.stringify({
    id: '1',
    type: 'error',
    payload: [{ message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }],
  })
  const delivered = JSON.stringify({
    id: '1',
    type: 'next',
    payload: { data: { orderUpdated: { id: 'order-1' } } },
  })
  const wsReq = (body: unknown) =>
    decodeProtocolRequest({ origin: 'https://app.example.test', method: 'WS', path: '/ws', body })
  const expectedKey = 'WS /ws#msg:connection_init,msg:subscribe|gql:subscription:orderUpdated'

  test('vulnerable shape: the recorder envelope keeps real sub-operation ids (never msg:unknown)', () => {
    assert.deepEqual(encodeWsFramesJson(sent), { frames: sent.map(t => JSON.parse(t)) })
    const enveloped = wsReq(encodeWsFramesJson(sent))
    assert.equal(enveloped.operationKey, expectedKey)
    assert.equal(enveloped.isReadOperation, false)
    // The raw newline-joined recorded body decodes through the same encoding.
    assert.equal(wsReq(sent.join('\n')).operationKey, expectedKey)
  })

  test('vulnerable shape: a refused subscription error frame after an ack is denied, never ok', () => {
    const d = wsReq(encodeWsFramesJson(sent))
    for (const res of [
      { status: 101, json: encodeWsFramesJson([ack, refused]) },
      { status: 101, body: [ack, refused].join('\n') },
    ]) {
      const decoded = decodeProtocolResponse(d, res)
      assert.equal(decoded.outcome, 'denied')
      assert.equal(decoded.hasSubstantiveData, false)
    }
  })

  test('clean twin: an ack followed by a delivered data frame is ok and substantive', () => {
    const d = wsReq(encodeWsFramesJson(sent))
    const decoded = decodeProtocolResponse(d, {
      status: 101,
      json: encodeWsFramesJson([ack, delivered]),
    })
    assert.equal(decoded.outcome, 'ok')
    assert.equal(decoded.hasSubstantiveData, true)
    // A lone frame keeps its single-frame decode (no envelope).
    assert.deepEqual(encodeWsFramesJson([ack]), JSON.parse(ack))
    assert.equal(
      wsReq(encodeWsFramesJson([sent[1]!])).operationKey,
      'WS /ws#msg:subscribe|gql:subscription:orderUpdated',
    )
  })
})
