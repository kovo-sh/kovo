/**
 * Proof (c60-7447775396, Bug Hunt `c9c84ce07`): the canonical refusal reading credited a tRPC `2xx` item as an attested
 * `auth_denied` refusal from its typed FORBIDDEN `error` alone, even when the same item served a `result.data` record
 * (beside the error, beside an `error: null` shadowed by a later error, or as a served `result` shadowed by a later
 * `result: null`). A served `result` in ANY sealed reading is never a refusal; the clean twin (a typed FORBIDDEN item
 * with no `result`) stays an attested `auth_denied` refusal.
 *
 * Ride-along (c60-620b75bca3): `enumPriorRoleContradicted` read each pre-read observation through the last-wins
 * `responseJson` fold, so `{"role":"member","role":"admin"}` read `admin` and never vetoed an `admin` prior role. Each
 * observation now reads every sealed reading: disagreeing readings are ambiguous and contradict (veto, fail closed).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph, type RawFactExchangeInput } from '../src/server/kernel/index.ts'
import {
  exchangeRefusal,
  isAttestedRefusal,
} from '../src/server/kernel/support/canonical-refusal.ts'
import { enumPriorRoleContradicted } from '../src/server/kernel/support/rbac-enum-subject-state.ts'

const ORIGIN = 'http://127.0.0.1:4000'
const ERR =
  '{"message":"no","code":-32003,"data":{"code":"FORBIDDEN","httpStatus":403,"path":"note.get"}}'
const REC = '{"data":{"id":"n-1","body":"owner-a private record"}}'

const trpcExchange = (
  id: string,
  responseBody: string,
  method: 'GET' | 'POST',
): RawFactExchangeInput => ({
  exchangeId: id,
  seq: 1,
  origin: ORIGIN,
  method,
  pathAndQuery:
    method === 'GET'
      ? '/api/trpc/note.get?input=%7B%22id%22%3A%22n-1%22%7D'
      : '/api/trpc/note.update',
  requestHeaders: { 'content-type': 'application/json', authorization: 'Bearer user-b' },
  requestBody: method === 'GET' ? null : '{"id":"n-1","body":"x"}',
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody,
  actorPersona: 'user-b',
})

const factOf = (body: string, method: 'GET' | 'POST' = 'GET') => {
  const f = buildEvidenceFactGraph({
    exchanges: [trpcExchange('x', body, method)],
    mintedCanaries: [],
  }).exchanges[0]
  assert.ok(f)
  assert.equal(f.transport, 'trpc')
  assert.equal(f.isReadOperation, method === 'GET')
  return f
}

const assertRefusal = (
  body: string,
  want: 'auth_denied' | 'none',
  method: 'GET' | 'POST' = 'GET',
) => {
  const f = factOf(body, method)
  assert.equal(exchangeRefusal(f), want)
  assert.equal(isAttestedRefusal(f), want === 'auth_denied')
}

describe('canonical refusal: tRPC served result beside FORBIDDEN', () => {
  test('clean twin: a typed FORBIDDEN tRPC item with no served result.data is an attested refusal', () => {
    assertRefusal(`{"error":${ERR}}`, 'auth_denied')
  })

  test('result.data + FORBIDDEN: a served record beside the error is never a refusal', () => {
    assertRefusal(`{"result":${REC},"error":${ERR}}`, 'none')
  })

  test('error:null + result.data + FORBIDDEN: a shadowed null error never hides the served record', () => {
    assertRefusal(`{"error":null,"result":${REC},"error":${ERR}}`, 'none')
  })

  test('duplicate result + result:null + FORBIDDEN: a later null result never hides the served one', () => {
    assertRefusal(`{"result":${REC},"result":null,"error":${ERR}}`, 'none')
  })

  test('batch: the clean twin stays refused; a served batch item never refuses', () => {
    assertRefusal(`[{"error":${ERR}}]`, 'auth_denied')
    assertRefusal(`[{"result":${REC},"error":${ERR}}]`, 'none')
  })

  test('write: a served result beside FORBIDDEN never refuses; the clean twin still does', () => {
    assertRefusal(`{"error":${ERR}}`, 'auth_denied', 'POST')
    assertRefusal(`{"result":${REC},"error":${ERR}}`, 'none', 'POST')
    assertRefusal(`{"result":${REC},"result":null,"error":${ERR}}`, 'none', 'POST')
  })
})

describe('canonical refusal: JSON-RPC served result beside a typed refusal (QA-CF0E-A)', () => {
  const RPC_ERR = '{"code":-32003,"message":"no","data":{"code":"FORBIDDEN"}}'
  const rpcFact = (responseBody: string) => {
    const f = buildEvidenceFactGraph({
      exchanges: [
        {
          ...trpcExchange('x', responseBody, 'POST'),
          pathAndQuery: '/rpc',
          requestBody: '{"jsonrpc":"2.0","id":1,"method":"note.get","params":{"id":"n-1"}}',
        },
      ],
      mintedCanaries: [],
    }).exchanges[0]
    assert.ok(f)
    assert.equal(f.transport, 'jsonrpc')
    return f
  }

  test('clean twin: a typed FORBIDDEN JSON-RPC error serving no result is an attested refusal', () => {
    assert.equal(
      exchangeRefusal(rpcFact(`{"jsonrpc":"2.0","id":1,"error":${RPC_ERR}}`)),
      'auth_denied',
    )
  })

  test('a JSON-RPC result served beside the typed error is never a refusal', () => {
    const body = `{"jsonrpc":"2.0","id":1,"result":${REC},"error":${RPC_ERR}}`
    assert.equal(exchangeRefusal(rpcFact(body)), 'none')
    assert.equal(isAttestedRefusal(rpcFact(body)), false)
  })

  test('a repeated result key whose last-wins copy is null never hides the served result', () => {
    const body = `{"jsonrpc":"2.0","id":1,"result":${REC},"result":null,"error":${RPC_ERR}}`
    assert.equal(exchangeRefusal(rpcFact(body)), 'none')
  })
})

describe('enumPriorRoleContradicted: sealed role observation', () => {
  const restExchange = (
    id: string,
    seq: number,
    method: string,
    body: string,
  ): RawFactExchangeInput => ({
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: '/api/users/u-2',
    requestHeaders: { 'content-type': 'application/json', authorization: 'Bearer user-a' },
    requestBody: method === 'GET' ? null : '{"role":"member"}',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: body,
    actorPersona: 'user-a',
  })

  const contradicted = (earlierBody: string): boolean => {
    const graph = buildEvidenceFactGraph({
      exchanges: [
        restExchange('earlier', 1, 'GET', earlierBody),
        restExchange('before', 2, 'GET', '{"id":"u-2","role":"admin"}'),
        restExchange('probe', 3, 'PATCH', '{"id":"u-2","role":"member"}'),
      ],
      mintedCanaries: [],
    })
    const [, before, probe] = graph.exchanges
    assert.ok(before && probe)
    return enumPriorRoleContradicted(graph, before, probe, 'role', 'u-2', 'admin')
  }

  test('clean twin: an earlier observation agreeing with the prior role does not contradict', () => {
    assert.equal(contradicted('{"id":"u-2","role":"admin"}'), false)
  })

  test('an earlier observation of a different role contradicts', () => {
    assert.equal(contradicted('{"id":"u-2","role":"member"}'), true)
  })

  test('a repeated role key whose last-wins fold agrees is ambiguous and contradicts (fail closed)', () => {
    assert.equal(contradicted('{"id":"u-2","role":"member","role":"admin"}'), true)
  })

  test('a repeated unrelated key never makes the agreeing role ambiguous', () => {
    assert.equal(contradicted('{"id":"u-2","note":"a","note":"b","role":"admin"}'), false)
  })
})
