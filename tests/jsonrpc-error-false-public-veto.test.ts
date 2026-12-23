// @kernel
/**
 * Proof (R3-05 c60-6734d85486): the public-route veto overlap read a JSON-RPC reply item's `error` member as
 * `error !== undefined && error !== null`, so an anonymous `{ result, error: false }` success item credited no data,
 * minted no overlap, and a cross-tenant member read of the same public method false-confirmed. The veto now reads the
 * member through the codec's ONE `errorSignals` predicate. TP control: a real JSON-RPC error object still refuses, so
 * an anonymous `-32001 Unauthorized` reply never vetoes the probe.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { errorSignals } from '../src/server/protocol/codecs/jsonrpc-ws.ts'
import { protocolOperationsOverlapForPublicVeto } from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'http://127.0.0.1:4000'
const JSON_CT = { 'content-type': 'application/json' }
const RECORD = '{"id":"rec-1","title":"tenant-a private record"}'
const call = (id: number, recordId: string): string =>
  JSON.stringify({ jsonrpc: '2.0', id, method: 'getRecord', params: { id: recordId } })
const ERROR_FALSE = `{"jsonrpc":"2.0","id":2,"error":false,"result":{"title":"public changelog"}}`
const UNAUTHORIZED = `{"jsonrpc":"2.0","id":2,"error":{"code":-32001,"message":"Unauthorized"}}`

const req = (body: string) => ({
  origin: ORIGIN,
  method: 'POST',
  path: '/rpc',
  headers: JSON_CT,
  body,
})
const res = (body: string) => ({
  status: 200,
  headers: JSON_CT,
  body,
  json: JSON.parse(body) as unknown,
})
const overlaps = (anonBody: string): boolean =>
  protocolOperationsOverlapForPublicVeto(
    req(call(2, 'rec-public')),
    res(anonBody),
    req(call(1, 'rec-1')),
    res(`{"jsonrpc":"2.0","id":1,"result":${RECORD}}`),
  )

const ex = (
  id: string,
  seq: number,
  over: Partial<RawFactExchangeInput>,
): RawFactExchangeInput => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/rpc',
  requestHeaders: JSON_CT,
  status: 200,
  responseHeaders: JSON_CT,
  actorPersona: null,
  ...over,
})
const probe = ex('prb', 1, {
  requestHeaders: { ...JSON_CT, authorization: 'Bearer member-b' },
  requestBody: call(1, 'rec-1'),
  actorPersona: 'member-b',
  tenant: 'tenant-b',
  responseBody: `{"jsonrpc":"2.0","id":1,"result":${RECORD}}`,
})
const anon = (responseBody: string) =>
  ex('anon', 2, { requestBody: call(2, 'rec-public'), responseBody })
const vetoed = (anonBody: string): boolean =>
  !hasPublicAccessVeto(
    buildEvidenceFactGraph({ exchanges: [probe, anon(anonBody)], mintedCanaries: [] }),
    {
      probeExchangeId: 'prb',
    },
  ).ok

describe('errorSignals: the one JSON-RPC `error` member reading', () => {
  test('absent, null and the literal false signal no failure', () => {
    for (const v of [undefined, null, false]) assert.equal(errorSignals(v), false, String(v))
  })
  test('error objects, strings and other falsy values fail closed as errors', () => {
    for (const v of [{ code: -32001, message: 'Unauthorized' }, 'Unauthorized', '', 0, {}, true])
      assert.equal(errorSignals(v), true, JSON.stringify(v))
  })
})

describe('public-route veto: an anonymous `{ result, error: false }` JSON-RPC reply is served data', () => {
  test('the anonymous error:false read overlaps the probe method', () => {
    assert.equal(overlaps(ERROR_FALSE), true)
  })
  test('the error:false anonymous read vetoes the cross-tenant probe through the fact graph', () => {
    assert.equal(vetoed(ERROR_FALSE), true)
  })
  test('TP control: a real -32001 Unauthorized error object never overlaps nor vetoes', () => {
    assert.equal(overlaps(UNAUTHORIZED), false)
    assert.equal(vetoed(UNAUTHORIZED), false)
  })
})
