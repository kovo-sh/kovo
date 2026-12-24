// @kernel
/**
 * Proof (QA-CF0E-A, c60-37a3d3f261 Leak 6, site 1): `isAuthDenied` / `isRefusalOutcome` credited a tRPC `200` serving
 * `result.data` beside a typed `FORBIDDEN` error as an attested refusal: the structured arm read only the decode, the
 * typed error and the credit-strict `isSubstantive` (always false on a `denied` decode). Every structured transport now
 * asks the ONE `servedBesideRefusal` reading: a served tRPC / JSON-RPC `result` or GraphQL root, in any sealed reading or
 * batch member (a cut body included), never credits a refusal. Clean twins (a typed refusal serving nothing) still do.
 * Facts come from the real `buildEvidenceFactGraph` builder over raw wire text.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  isAuthDenied,
  isNotFoundOutcome,
  isRefusalOutcome,
  servedBesideRefusal,
} from '../src/server/kernel/fact-graph/predicates.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://127.0.0.1:4000'
const JSON_CT = { 'content-type': 'application/json' }
const TRPC_ERR = (code: string): string =>
  `{"message":"no","code":-32003,"data":{"code":"${code}","httpStatus":403,"path":"note.get"}}`
const REC = '{"id":"n-1","body":"owner-a private record"}'

const factOf = (over: Partial<RawFactExchangeInput>): FactExchange => {
  const f = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'x',
        seq: 1,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/trpc/note.get?input=%7B%22id%22%3A%22n-1%22%7D',
        requestHeaders: { ...JSON_CT, authorization: 'Bearer user-b' },
        status: 200,
        responseHeaders: JSON_CT,
        actorPersona: 'user-b',
        ...over,
      },
    ],
    mintedCanaries: [],
  }).exchanges[0]
  assert.ok(f)
  return f
}
const trpc = (responseBody: string): FactExchange => {
  const f = factOf({ responseBody })
  assert.equal(f.transport, 'trpc')
  return f
}
const jsonRpc = (responseBody: string): FactExchange => {
  const f = factOf({
    method: 'POST',
    pathAndQuery: '/rpc',
    requestBody: '{"jsonrpc":"2.0","id":1,"method":"note.get","params":{"id":"n-1"}}',
    responseBody,
  })
  assert.equal(f.transport, 'jsonrpc')
  return f
}
const assertDenied = (f: FactExchange, want: boolean): void => {
  assert.equal(f.semanticOutcome, 'denied')
  assert.equal(f.hasTypedDenialError, true)
  assert.equal(servedBesideRefusal(f), !want)
  assert.equal(isAuthDenied(f), want)
  assert.equal(isRefusalOutcome(f), want)
}

describe('isAuthDenied: data served beside a typed refusal never credits a refusal', () => {
  test('clean twin: a typed FORBIDDEN tRPC error serving no result is an attested denial', () => {
    assertDenied(trpc(`{"error":${TRPC_ERR('FORBIDDEN')}}`), true)
  })

  test('tRPC 200 result.data beside FORBIDDEN is no refusal', () => {
    assertDenied(trpc(`{"result":{"data":${REC}},"error":${TRPC_ERR('FORBIDDEN')}}`), false)
  })

  test('tRPC SuperJSON-framed result beside FORBIDDEN is no refusal', () => {
    const body = `{"result":{"data":{"json":${REC},"meta":{"values":{}}}},"error":${TRPC_ERR('FORBIDDEN')}}`
    assertDenied(trpc(body), false)
  })

  test('a repeated result key whose last-wins copy is null still serves (sealed readings)', () => {
    const body = `{"result":{"data":${REC}},"result":null,"error":${TRPC_ERR('FORBIDDEN')}}`
    // c60-2ad13e4832: the builder holds no last-wins reading of a repeated key, so no typed denial is credited either.
    const f = trpc(body)
    assert.equal(f.responseJson, undefined)
    assert.equal(f.semanticOutcome, 'denied')
    assert.equal(f.hasTypedDenialError, false)
    assert.equal(servedBesideRefusal(f), true)
    assert.equal(isAuthDenied(f), false)
    assert.equal(isRefusalOutcome(f), false)
  })

  test('typed NOT_FOUND beside a served result is no not-found answer either', () => {
    const served = trpc(`{"result":{"data":${REC}},"error":${TRPC_ERR('NOT_FOUND')}}`)
    assert.equal(servedBesideRefusal(served), true)
    assert.equal(isNotFoundOutcome(served), false)
    assert.equal(isRefusalOutcome(served), false)
    const clean = trpc(`{"error":${TRPC_ERR('NOT_FOUND')}}`)
    assert.equal(servedBesideRefusal(clean), false)
    assert.equal(isNotFoundOutcome(clean), true)
  })

  test('JSON-RPC result beside a typed FORBIDDEN error is no refusal; a JSON-RPC 1.0 null result is', () => {
    const err = '{"code":-32003,"message":"no","data":{"code":"FORBIDDEN"}}'
    assertDenied(jsonRpc(`{"jsonrpc":"2.0","id":1,"error":${err}}`), true)
    assertDenied(jsonRpc(`{"jsonrpc":"2.0","id":1,"result":${REC},"error":${err}}`), false)
    assertDenied(jsonRpc(`{"id":1,"result":null,"error":${err}}`), true)
  })

  test('a cut tRPC body (short of its Content-Length) beside FORBIDDEN may serve a result (fail closed)', () => {
    const body = `{"error":${TRPC_ERR('FORBIDDEN')}}`
    const cut = factOf({
      responseBody: body,
      responseHeaders: { ...JSON_CT, 'content-length': String(body.length + 64) },
    })
    assert.equal(cut.transport, 'trpc')
    assertDenied(cut, false)
  })
})
