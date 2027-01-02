/**
 * S2-B: a WebSocket frame keeps every routing member it spells, JSON-RPC framing is never hidden by one, two transports on
 * one path always overlap for the public veto, and one typed refusal is never read off a `207` / `208`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  isEnvelopedDenialStatus,
  protocolOperationsOverlapForPublicVeto,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'

const ws = (body: unknown): ProtocolRequestInput => ({ method: 'WS', path: '/sync', body })
const post = (body: unknown, path = '/api/search'): ProtocolRequestInput => ({
  method: 'POST',
  path,
  headers: { 'content-type': 'application/json' },
  body,
})
const served = { status: 200, json: { data: { id: 'r1' } } }
const overlap = (anon: ProtocolRequestInput, probe: ProtocolRequestInput): boolean =>
  protocolOperationsOverlapForPublicVeto(anon, served, probe, served)
const candidatesOf = (body: unknown): Record<string, string> => {
  const op = decodeProtocolRequest(ws(body))
  assert.equal(op.transport, 'ws')
  return op.transport === 'ws' ? Object.fromEntries(op.framing.typeCandidates) : {}
}
const gql = (field: string) => ({
  id: '1',
  type: 'subscribe',
  payload: { query: `subscription { ${field} { id } }` },
})

describe('WebSocket routing members', () => {
  test('every member is a candidate and the unselected one stays an argument', () => {
    const frame = { type: 'x', event: 'items:list', q: 'a' }
    assert.deepEqual(candidatesOf(frame), { type: 'msg:x', event: 'msg:items\\:list' })
    assert.deepEqual(decodeProtocolRequest(ws(frame)).args, { event: 'items:list', q: 'a' })
  })

  test('a JSON-RPC 2.0 frame is its call beside any routing member', () => {
    const op = decodeProtocolRequest(
      ws({ jsonrpc: '2.0', method: 'items.get', id: 1, type: 'x', params: { id: 'r1' } }),
    )
    assert.equal(op.opId, 'msg:jsonrpc:items.get')
    assert.deepEqual(op.args, { id: 'r1' })
    assert.ok(op.transport === 'ws' && op.framing.kind === 'jsonrpc_ws')
    assert.equal(op.framing.batchIntegrity, 'single')
  })

  test('batch integrity is closed: a conversation takes the worst batch it holds', () => {
    const call = { jsonrpc: '2.0', method: 'a', id: 1 }
    const integrity = (body: unknown) => {
      const op = decodeProtocolRequest(ws(body))
      return op.transport === 'ws' && op.framing.kind === 'jsonrpc_ws'
        ? op.framing.batchIntegrity
        : null
    }
    assert.equal(integrity([call]), 'valid_batch')
    assert.equal(integrity([call, { nope: 1 }]), 'refused_batch')
    assert.equal(integrity({ frames: [call, [call], [call, 5]] }), 'refused_batch')
    assert.equal(integrity({ frames: [call, [call]] }), 'valid_batch')
  })

  test('a positional tuple stays opaque', () => {
    assert.deepEqual(decodeProtocolRequest(ws([1, 'items.get', {}])).fidelity, {
      kind: 'opaque',
      reason: 'ws_unknown_frame',
    })
  })
})

describe('public veto overlap', () => {
  test('a decoy routing member, JSON-RPC framing or both never hide a shared event', () => {
    const anon = ws({ event: 'items:list' })
    assert.equal(overlap(anon, ws({ type: 'x', event: 'items:list' })), true)
    assert.equal(
      overlap(anon, ws({ jsonrpc: '2.0', method: 'x', id: 1, event: 'items:list' })),
      true,
    )
    assert.equal(overlap(anon, ws({ ...gql('secret'), event: 'items:list' })), true)
    assert.equal(overlap(anon, ws({ type: 'x', event: 'items:secret' })), false)
  })

  test('distinct GraphQL subscriptions stay apart; JSON-RPC members added to one do not hide it', () => {
    assert.equal(overlap(ws(gql('ticks')), ws(gql('secret'))), false)
    const forged = { ...gql('ticks'), jsonrpc: '2.0', method: 'x' }
    assert.equal(overlap(ws(gql('ticks')), ws(forged)), true)
  })

  test('conversations meet frame by frame, never on a shared opening frame alone', () => {
    const talk = (event: object) => ws({ frames: [{ type: 'hello' }, event] })
    const anon = talk({ event: 'items:list' })
    assert.equal(overlap(anon, talk({ type: 'x', event: 'items:list' })), true)
    assert.equal(overlap(anon, talk({ event: 'items:secret' })), false)
  })

  test('two transports overlap on one path and never across paths', () => {
    const forged = { jsonrpc: '2.0', method: 'x', id: 1, q: 'a' }
    assert.equal(overlap(post({ q: 'a' }), post(forged)), true)
    assert.equal(overlap(post(forged), post({ q: 'a' })), true)
    assert.equal(overlap(post({ q: 'a' }, '/api/other'), post(forged)), false)
  })
})

describe('typed refusal status', () => {
  test('whole 2xx on any transport, 101 on a WebSocket only, never 207 / 208', () => {
    for (const status of [200, 201, 204]) assert.ok(isEnvelopedDenialStatus('rest', status))
    for (const status of [101, 207, 208, 302, 403])
      assert.equal(isEnvelopedDenialStatus('jsonrpc', status), false)
    assert.equal(isEnvelopedDenialStatus('ws', 101), true)
    assert.equal(isEnvelopedDenialStatus('ws', 207), false)
  })

  test('the clean envelope is minted under 200 and refused under 207', () => {
    const json = { jsonrpc: '2.0', id: 1, error: { code: 1, data: { code: 'FORBIDDEN' } } }
    const clean = (status: number) => {
      const d = decodeProtocolResponse(post({ jsonrpc: '2.0', method: 'a', id: 1 }), {
        status,
        json,
      })
      return d.outcome === 'denied' && d.cleanTypedEnvelope
    }
    assert.equal(clean(200), true)
    assert.equal(clean(207), false)
  })
})
