/**
 * A declared root field that ran and failed shows the path that serves its schema, whatever code its error carries (Rung 1,
 * hermetic, `$0`). A request refused before it ran shows nothing, even when the refusal names the field. Hops come from the
 * real tap (`routeHopOf`) over real request and response bytes. No internal mock.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { buildSurfaceTopology } from '../src/server/discovery/surface-topology.ts'
import { declaredGraphqlRowsOf } from '../src/server/engine/coding-swarm/declared-graphql-surface.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { routeHopOf } from '../src/server/engine/coding-swarm/swarm-hop-tap.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { rootCaller } from './helpers/route-hops.ts'

const TARGET = 'http://app-a.test'
const PATH = '/graphql'
const SCHEMA =
  'type Query { invoice(id: ID): Row audit: [Row] }\ntype Mutation { pay(id: ID): Row }'
const ASK = { query: '{ bill: invoice(id: "1") { id } }' }

/** The operations placed on the path, and those left unplaced, after one `200` answer to `request`. */
function placedBy(t: TestContext, request: unknown, answer: unknown) {
  const repoDir = mkdtempSync(join(tmpdir(), 'kovo-gql-untyped-'))
  t.after(() => rmSync(repoDir, { recursive: true, force: true }))
  writeFileSync(join(repoDir, 'schema.graphql'), SCHEMA)
  const adapter = new RunSurfaceAdapter({
    target: TARGET,
    ledger: new RunSurfaceLedger(),
    counter: () => {},
    personas: [{ id: 'mia', authenticated: true }],
    onAnomaly: () => {},
  })
  adapter.seedDeclaredGraphql(
    declaredGraphqlRowsOf(repoDir, buildSurfaceTopology(repoDir, null)).rows,
  )
  const sent = {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(request),
  }
  const hop = routeHopOf(
    {
      requestAuth: 'unattested',
      anonymousCarriers: null,
      persona: 'mia',
      req: {
        ...{ url: `${TARGET}${PATH}`, ...sent, caller: rootCaller() },
        round: { kind: 'no_round', reason: 'test' },
        routeStamp: { round: 1, wireRoute: PATH },
      },
      ...{ proveHop: true, status: 200, responseHeaders: {}, pageUrl: `${TARGET}${PATH}` },
      ...{ responseBody: JSON.stringify(answer), exchangeId: 'ex-1', servedIdParamsOf: () => [] },
      operationKeyOf: () =>
        decodeProtocolRequest({ origin: TARGET, path: PATH, ...sent }).operationKey,
    },
    name => assert.fail(name),
  )
  assert.ok(hop)
  adapter.recordHop(hop)
  const { operations, unplaced_graphql_operations } = adapter.coverage()
  const placed = operations.filter(o => o.sources.includes('declared_spec')).map(o => o.op)
  return { placed: placed.toSorted(), unplaced: unplaced_graphql_operations.length }
}

const ALL = {
  placed: [
    'POST /graphql#gql:mutation:pay',
    'POST /graphql#gql:query:audit',
    'POST /graphql#gql:query:invoice',
  ],
  unplaced: 0,
}
const NONE = { placed: [], unplaced: 3 }

describe('a declared field that ran and failed', () => {
  for (const [name, extensions] of [
    ['no code', undefined],
    ['an internal error code', { code: 'INTERNAL_SERVER_ERROR' }],
    ['a typed denial', { code: 'FORBIDDEN' }],
  ] as const)
    test(`TP: places its schema with ${name}`, t => {
      const error = { message: 'boom', path: ['bill'], ...(extensions && { extensions }) }
      assert.deepEqual(placedBy(t, ASK, { data: null, errors: [error] }), ALL)
    })

  test('TP: an error deep inside the field, in one slot of a batch, places it', t => {
    const errors = [{ message: 'boom', path: ['bill', 'id'] }]
    const batch = [{ query: '{ nothing }' }, ASK]
    const refused = { errors: [{ message: 'Cannot query field "nothing"' }] }
    assert.deepEqual(placedBy(t, batch, [refused, { data: null, errors }]), ALL)
  })
})

describe('clean twin: a request that never ran the field places nothing', () => {
  const message = 'Cannot query field "invoice" on type "Query".'
  for (const [name, answer] of [
    ['a refusal without a path', { errors: [{ message }] }],
    ['a refusal without a path beside a null data', { data: null, errors: [{ message }] }],
    ['a refusal that names the field but has no data', { errors: [{ message, path: ['bill'] }] }],
    [
      'a refusal whose path is a document path',
      { data: null, errors: [{ message, path: ['query', 'bill'] }] },
    ],
    ['an error of another field', { data: null, errors: [{ message: 'boom', path: ['invoice'] }] }],
  ] as const)
    test(name, t => assert.deepEqual(placedBy(t, ASK, answer), NONE))
})
