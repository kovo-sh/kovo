/**
 * c60-836a8d3c6d: the proof-window mint gates a GraphQL-read `POST` on the wire-attested protocol, never the request
 * body shape. A sibling worker's REST `POST /api/items {name, query: "query{...}"}` (or `?query=`) decodes as a
 * GraphQL query, yet the server ran a real create: the window counts it (`foreign_mutations_in_window`). A real
 * GraphQL query whose recorded response is the spec envelope over its root fields stays a read (no recall loss).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  NO_SIGN_IN_CREDIT,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const JSON_CT = { 'content-type': 'application/json' }

const member = (exchangeId: string, method: string, path: string) =>
  ({
    exchangeId,
    seq: 0,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
  }) as never as RecordedProveExchange

interface Sibling {
  readonly pathAndQuery: string
  readonly body: string
  readonly response: string | null
}

function foreignInWindow(sibling: Sibling) {
  const log = new HostFactLog()
  const hop = (exchangeId: string, method: string, pathAndQuery: string) =>
    log.recordExchange({ exchangeId, method, origin: ORIGIN, pathAndQuery, status: 200 })
  hop('a1', 'POST', '/api/notes')
  hop('a2', 'DELETE', '/api/notes/n-1')
  log.recordExchange({
    exchangeId: 's1',
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: sibling.pathAndQuery,
    status: 200,
    requestHeaders: JSON_CT,
    rawRequestBody: sibling.body,
    responseHeaders: JSON_CT,
    rawResponseBody: sibling.response,
  })
  hop('a3', 'GET', '/api/notes/n-1')
  const round = [
    member('a1', 'POST', '/api/notes'),
    member('a2', 'DELETE', '/api/notes/n-1'),
    member('a3', 'GET', '/api/notes/n-1'),
  ]
  const w = proveOriginQuiesceWindow(
    { kind: 'recorded', factLog: log, recordedIds: new Set<string>() },
    round,
    judgedQuiesceSpan(round),
    {
      inScopeOrigins: new Set(),
      signInCredit: NO_SIGN_IN_CREDIT,
      leaseWindowOf: () => ({ kind: 'hop_lease' }),
    },
  )
  assert.equal(w.kind, 'run_window')
  if (w.kind !== 'run_window' || w.proof.kind !== 'broker_origin_quiesced')
    throw new Error('broker_origin_quiesced run window expected')
  return w.proof
}

describe('quiesce window: GraphQL-shaped REST POST is a foreign mutation (c60)', () => {
  it('a REST create whose JSON body carries a query string is counted; the kernel rejects', () => {
    const proof = foreignInWindow({
      pathAndQuery: '/api/items',
      body: JSON.stringify({ name: 'x', query: 'query { items { id } }' }),
      response: JSON.stringify({ id: 7, name: 'x', query: 'query { items { id } }' }),
    })
    assert.equal(proof.foreignMutationsInWindow, 1)
    assert.equal(originQuiesceReject(proof, 'delete'), 'foreign_mutations_in_window')
  })

  it('a REST create carrying `?query=` is counted', () => {
    const proof = foreignInWindow({
      pathAndQuery: `/api/items?query=${encodeURIComponent('query { items { id } }')}`,
      body: JSON.stringify({ name: 'x' }),
      response: JSON.stringify({ id: 8, name: 'x' }),
    })
    assert.equal(proof.foreignMutationsInWindow, 1)
  })

  it('an unrecorded response never attests a read (fail closed)', () => {
    const proof = foreignInWindow({
      pathAndQuery: '/graphql',
      body: JSON.stringify({ query: 'query { items { id } }' }),
      response: null,
    })
    assert.equal(proof.foreignMutationsInWindow, 1)
  })

  it('clean twin: an attested GraphQL query (spec envelope over its root fields) stays a read', () => {
    const proof = foreignInWindow({
      pathAndQuery: '/graphql',
      body: JSON.stringify({ query: 'query Items { items { id } }' }),
      response: JSON.stringify({ data: { items: [{ id: 1 }] } }),
    })
    assert.equal(proof.foreignMutationsInWindow, 0)
    assert.equal(originQuiesceReject(proof, 'delete'), null)
  })
})
