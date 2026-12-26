/**
 * W1-04 (rung 1, pure): a `2xx` GraphQL / tRPC / JSON-RPC reply past the host's JSON ceiling is unread. It is no refusal
 * of the probe (its peers' refusals still restrict it) and it never lifts the public-object veto. The same envelopes
 * under the ceiling keep their reading.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { decodeProtocolResponse } from '../src/server/protocol/operation-ir.ts'
import { MAX_JSON_PARSE_CHARS } from '../src/server/protocol/wire-payload.ts'
import { replyServingOf } from '../src/server/verify/policy-corroboration/reply-serving.ts'
import {
  decodedRequestOf,
  isRefusedProbe,
  probedObjectServedAnonymously,
  servesAnonymously,
  wirePeerDenialsOf,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const PAD = 'n'.repeat(MAX_JSON_PARSE_CHARS)
const UNREAD = { kind: 'unread', ceiling: 'json_oversized' }

const fact = (request: Partial<KisFact>, body: unknown, over: Partial<KisFact> = {}): KisFact => ({
  exchangeId: 'probe',
  seq: 2,
  origin: 'http://app-a.test',
  method: 'POST',
  path: '/',
  requestHeaders: { 'content-type': 'application/json' },
  responseHeaders: { 'content-type': 'application/json' },
  status: 200,
  responseBody: typeof body === 'string' ? body : JSON.stringify(body),
  actorPersona: 'member_a',
  actorTenant: 't-a',
  actorRole: 'member',
  isAnonymous: false,
  ...request,
  ...over,
})
const ANON = {
  exchangeId: 'anon',
  seq: 1,
  actorPersona: null,
  actorTenant: null,
  isAnonymous: true,
}

const servingOf = (f: KisFact) =>
  replyServingOf(
    decodeProtocolResponse(decodedRequestOf(f), {
      status: f.status,
      headers: f.responseHeaders,
      body: f.responseBody,
    }),
  )

const gql = (query: string): Partial<KisFact> => ({
  path: '/graphql',
  requestBody: JSON.stringify({ query, variables: { id: 9 } }),
})
const TRANSPORTS = [
  {
    name: 'graphql',
    request: gql('query P($id: Int!) { item(id: $id) { id notes } }'),
    served: (notes: string) => ({ data: { item: { id: 9, notes } } }),
    refused: { data: null, errors: [{ message: 'refused', extensions: { code: 'FORBIDDEN' } }] },
  },
  {
    name: 'trpc',
    request: { method: 'GET', path: '/api/trpc/item.get', query: { input: '{"id":9}' } },
    served: (notes: string) => ({ result: { data: { id: 9, notes } } }),
    refused: {
      error: { message: 'refused', code: -32003, data: { code: 'FORBIDDEN', httpStatus: 403 } },
    },
  },
  {
    name: 'jsonrpc',
    request: {
      path: '/rpc',
      requestBody: '{"jsonrpc":"2.0","id":1,"method":"item.get","params":{"id":9}}',
    },
    served: (notes: string) => ({ jsonrpc: '2.0', id: 1, result: { id: 9, notes } }),
    refused: {
      jsonrpc: '2.0',
      id: 1,
      error: { code: -32003, message: 'refused', data: { code: 'FORBIDDEN' } },
    },
  },
] as const

for (const { name, request, served, refused } of TRANSPORTS)
  describe(`${name}: a 2xx reply past the host ceiling`, () => {
    const denialsOf = (probe: KisFact): number => {
      const peer = fact(request, refused, { exchangeId: 'peer', seq: 0, actorPersona: 'member_b' })
      const facts = [peer, probe, ...rankedAbove(peer, probe)]
      return wirePeerDenialsOf(exportSnapshotOf(facts, 'probe'), probe).length
    }
    const isPublic = (anonBody: unknown): boolean => {
      const probe = fact(request, served('short'))
      const facts = [fact(request, anonBody, ANON), probe]
      return probedObjectServedAnonymously(exportSnapshotOf(facts, 'probe'), probe)
    }

    test('TP: an oversized probe is unread, never refused, and keeps the refusal of its peer', () => {
      const probe = fact(request, served(PAD))
      assert.deepEqual(servingOf(probe), UNREAD)
      assert.equal(isRefusedProbe(probe), false)
      assert.equal(denialsOf(probe), 1)
    })

    test('clean twin: an oversized anonymous answer keeps the object public', () => {
      assert.equal(servesAnonymously(fact(request, served(PAD), ANON)), true)
      assert.equal(isPublic(served(PAD)), true)
    })

    test('under the ceiling a served record is served and public', () => {
      const probe = fact(request, served('short'))
      assert.deepEqual(servingOf(probe), { kind: 'served' })
      assert.equal(isRefusedProbe(probe), false)
      assert.equal(denialsOf(probe), 1)
      assert.equal(isPublic(served('short')), true)
    })

    test('under the ceiling a data-free denial refuses the probe and serves nobody', () => {
      const probe = fact(request, refused)
      assert.deepEqual(servingOf(probe), { kind: 'data_free', outcome: 'denied' })
      assert.equal(isRefusedProbe(probe), true)
      assert.equal(denialsOf(probe), 0)
      assert.equal(servesAnonymously(fact(request, refused, ANON)), false)
      assert.equal(isPublic(refused), false)
    })
  })

test('an oversized answer projecting no leaf is still unread, so the veto stands', () => {
  const request = TRANSPORTS[0].request
  const hollow = `{"data":{${' '.repeat(MAX_JSON_PARSE_CHARS)}}}`
  assert.equal(servesAnonymously(fact(request, hollow, ANON)), true)
  assert.equal(servesAnonymously(fact(request, '{"data":{}}', ANON)), false)
})

test('an oversized anonymous write answer may have landed', () => {
  const request = gql('mutation M($id: Int!) { archive(id: $id) { id notes } }')
  assert.equal(servesAnonymously(fact(request, { data: { archive: { notes: PAD } } }, ANON)), true)
})

test('data beside an error is served, and each data-free failure keeps its outcome', () => {
  const request = TRANSPORTS[0].request
  const errors = (code: string) => [{ message: 'failed', extensions: { code } }]
  const partial = { data: { item: { id: 9 } }, errors: errors('FORBIDDEN') }
  assert.deepEqual(servingOf(fact(request, partial)), { kind: 'served' })
  for (const [code, outcome] of [
    ['NOT_FOUND', 'not_found'],
    ['BAD_USER_INPUT', 'invalid'],
    ['INTERNAL_SERVER_ERROR', 'error'],
  ] as const)
    assert.deepEqual(servingOf(fact(request, { data: null, errors: errors(code) })), {
      kind: 'data_free',
      outcome,
    })
})

test('REST: an untyped error body stays served, a typed refusal serves nobody', () => {
  const read = { method: 'GET', path: '/items/9', requestHeaders: {} }
  assert.equal(servesAnonymously(fact(read, { error: { code: 'INTERNAL' } }, ANON)), true)
  assert.equal(servesAnonymously(fact(read, { error: { code: 'FORBIDDEN' } }, ANON)), false)
  assert.equal(servesAnonymously(fact(read, { id: 9, notes: PAD }, ANON)), true)
})
