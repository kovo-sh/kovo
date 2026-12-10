/**
 * JSON-RPC read-method classification fails closed (R3-05 codec hardening, RJ-16).
 *
 * Defensive QA framing: a JSON-RPC call must never decode as a read operation from its method NAME (`delete_list`,
 * `mark_read`, `getUser`), otherwise the fact graph drops a state change from `interveningMutations` and a clean-twin
 * differential can credit it as a cross-tenant read. Read-ness is the HTTP method's alone (RFC 9110 replay-safe
 * `GET` / `HEAD` / `OPTIONS`, DA2 L04 P0-1): a `POST` call is never a readback, whatever it is named. Pure, in-process.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  buildEvidenceFactGraph,
  type RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/index.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'

const SNAKE_MUTATORS = [
  'delete_list',
  'create_list',
  'drop_view',
  'save_search',
  'reset_count',
  'execute_query',
  'mark_read',
  'increment_count',
] as const
const READS = ['eth_getBalance', 'users.list', 'getUser', 'get_user', 'list_users'] as const

const rpcIsRead = (method: string, httpMethod = 'POST'): boolean =>
  decodeProtocolRequest({
    method: httpMethod,
    path: '/rpc',
    body: { jsonrpc: '2.0', id: 1, method },
  }).isReadOperation

describe('JSON-RPC calls are never reads: neither the method-name verb nor a GET carrier', () => {
  for (const m of SNAKE_MUTATORS) {
    test(`${m} (and namespaced svc.${m}) is non-read, also on a GET carrier`, () => {
      assert.equal(rpcIsRead(m), false)
      assert.equal(rpcIsRead(`svc.${m}`), false)
      assert.equal(rpcIsRead(m, 'GET'), false)
    })
  }

  for (const m of READS) {
    test(`${m} is non-read on every HTTP method (body-carried procedure is opaque)`, () => {
      assert.equal(rpcIsRead(m), false)
      assert.equal(rpcIsRead(m, 'GET'), false)
      assert.equal(rpcIsRead(m, 'PUT'), false)
    })
  }

  test('a batch mixing a read with a snake mutator is non-read', () => {
    const d = decodeProtocolRequest({
      method: 'POST',
      path: '/rpc',
      body: [
        { jsonrpc: '2.0', id: 1, method: 'getUser' },
        { jsonrpc: '2.0', id: 2, method: 'mark_read' },
      ],
    })
    assert.equal(d.isReadOperation, false)
  })

  test('compound verbs in namespaced tails stay vetoed', () => {
    for (const m of ['eth_getOrCreateX', 'ns_findAndModify', 'list_and_purge', 'get_or_create']) {
      assert.equal(rpcIsRead(m), false, m)
    }
  })
})

describe('clean-twin FP pin: JSON-RPC calls are never omitted from interveningMutations', () => {
  const ex = (
    exchangeId: string,
    seq: number,
    method: string,
    httpMethod = 'POST',
  ): RawFactExchangeInput => ({
    exchangeId,
    seq,
    origin: 'https://app.example.test',
    method: httpMethod,
    pathAndQuery: '/rpc',
    actorPersona: 'tenant-a:member',
    tenant: 'tenant-a',
    requestHeaders: { 'content-type': 'application/json', authorization: 'Bearer parity-rpc-a' },
    requestJson: { jsonrpc: '2.0', id: seq, method, params: { listId: 'list-9' } },
    status: 200,
    responseJson: { jsonrpc: '2.0', id: seq, result: { id: 'list-9', ok: true } },
  })

  test('every snake mutator lands in interveningMutations and never in readbacks', () => {
    const exchanges = SNAKE_MUTATORS.map((m, i) => ex(`mut-${i}`, i + 1, m))
    const graph = buildEvidenceFactGraph({ exchanges })
    const mutIds = new Set(graph.interveningMutations.map(m => m.exchangeId))
    const readIds = new Set(graph.readbacks.map(r => r.exchangeId))
    for (const e of exchanges) {
      assert.ok(mutIds.has(e.exchangeId), `${e.exchangeId} must be an intervening mutation`)
      assert.ok(!readIds.has(e.exchangeId), `${e.exchangeId} must not be a readback`)
    }
  })

  test('a POST accessor-named call is an intervening mutation, never a readback', () => {
    const graph = buildEvidenceFactGraph({ exchanges: [ex('read-1', 1, 'eth_getBalance')] })
    assert.deepEqual(
      graph.interveningMutations.map(m => m.exchangeId),
      ['read-1'],
    )
    assert.equal(graph.readbacks.length, 0)
  })

  test('a GET-carried grant_read share is an intervening mutation, never a readback (R3-05 DA2 K2)', () => {
    const graph = buildEvidenceFactGraph({ exchanges: [ex('share-1', 1, 'grant_read', 'GET')] })
    assert.deepEqual(
      graph.interveningMutations.map(m => m.exchangeId),
      ['share-1'],
    )
    assert.equal(graph.readbacks.length, 0)
  })
})
