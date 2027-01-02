/**
 * Served OpenAPI feedback over the REAL route ledger (Rung 1, hermetic, `$0`): a served spec's `paramSlots` are
 * published whoever saw the route first, and a body Phase-0 already published is never folded again.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

import { parseGraphqlIntrospectionOperations } from '../src/server/discovery/route-ir/graphql-introspection.ts'
import { planeOpenapiRoutesOf } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { discoveredOps } from './helpers/route-coverage.ts'
import { tappedHop } from './helpers/route-hops.ts'

const TARGET = 'http://app-a.test'

function harness(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'served-spec-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const exchangesDir = join(root, 'exchanges')
  const plane = join(root, 'shared')
  mkdirSync(exchangesDir, { recursive: true })
  const counts = new Map<string, number>()
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: (name, delta = 1) => void counts.set(name, (counts.get(name) ?? 0) + delta),
    personas: [{ id: 'alice', authenticated: true }],
    onAnomaly: () => {},
  })
  let seq = 0
  /** `opId`: the operation the host decoded from the request (`''`: a REST one). */
  const servedSpec = (path: string, body: string, method = 'GET', opId = '') => {
    const stem = `r${(seq += 1)}-e1`
    const bodyDigest = createHash('sha256').update(body).digest('hex')
    writeFileSync(join(exchangesDir, `${stem}.body`), body)
    const exchanges = [
      {
        ...{ exchangeId: stem, persona: 'alice', method, path, status: 200 },
        universe: { kind: 'canonical' as const },
        ...{ bytes: body.length, preview: '', bodyDigest, foreignCanaryHits: [] },
        archive: {
          origin: TARGET,
          artifact: `/kovo-scratch/exchanges/${stem}.body`,
          meta: `/kovo-scratch/exchanges/${stem}.meta.json`,
          ...{ contentType: 'application/json', bodyBytes: body.length, bodyDigest },
          bodyTruncated: false,
        },
      },
    ]
    if (opId !== '') {
      const operationKey = `${method} ${path}#${opId}`
      const sent = { url: `${TARGET}${path}`, method, persona: 'alice', status: 200 }
      ledger.recordHop(tappedHop({ ...sent, exchangeId: stem, round: 0, operationKey }))
      ledger.foldExplore({ workerId: 'w1', roundId: stem, exchanges, personaCount: 1, plane })
    }
    ledger.foldServedSpecs({ exchanges, exchangesDir, plane })
  }
  const published = () =>
    planeOpenapiRoutesOf(plane).map(r => [`${r.method} ${r.pathTemplate}`, r.paramSlots])
  return { ledger, plane, servedSpec, published, counts }
}

const specOf = (title: string, paths: Record<string, unknown>): string =>
  JSON.stringify({ openapi: '3.0.3', info: { title, version: '1' }, paths })

const writeOp = (field: string) => ({
  requestBody: {
    content: {
      'application/json': {
        schema: { type: 'object', properties: { [field]: { type: 'string' } } },
      },
    },
  },
})

test('a served spec publishes paramSlots after wire_index and source sightings, once per route', t => {
  const { ledger, plane, servedSpec, published } = harness(t)
  mkdirSync(plane, { recursive: true })
  const wireIndexFile = join(plane, 'wire-index.jsonl')
  const frame = { method: 'GET', url: `${TARGET}/reports`, status: 200, visit: 'v1', line: 1 }
  writeFileSync(wireIndexFile, `${JSON.stringify({ ...frame, persona: 'alice' })}\n`)
  ledger.foldWireIndex(wireIndexFile)
  ledger.declareSource([{ method: 'PUT', pathTemplate: '/notes' }])
  ledger.seedDeclaredRoutes([{ method: 'POST', pathTemplate: '/declared' }])
  assert.deepEqual(discoveredOps(ledger), ['GET /reports', 'PUT /notes', 'POST /declared'])
  const query = { parameters: [{ name: 'from', in: 'query', schema: { type: 'string' } }] }
  const paths = {
    '/reports': { get: query },
    '/notes': { put: writeOp('body') },
    '/declared': { post: writeOp('x') },
  }
  servedSpec('/openapi.json', specOf('app-a', paths))
  const once = [
    ['GET /reports', [{ name: 'from', location: 'query' }]],
    ['PUT /notes', [{ name: 'body', location: 'body' }]],
  ]
  assert.deepEqual(published(), once, 'a declared row is already published')
  servedSpec('/v3/api-docs', specOf('app-a again', paths))
  assert.deepEqual(published(), once, 'a served row is published once')
})

test('a body Phase-0 already published adds no rows; another document of the target does', t => {
  const { ledger, servedSpec, published } = harness(t)
  const first = specOf('public', { '/items': { get: {} } })
  ledger.seedServedSpecDocuments([
    { bodyDigest: createHash('sha256').update(first).digest('hex'), mount: '' },
  ])
  servedSpec('/openapi.json', first)
  assert.deepEqual(discoveredOps(ledger), [])
  servedSpec('/v3/api-docs', specOf('internal', { '/audit': { delete: {} } }))
  assert.deepEqual(
    published().map(([op]) => op),
    ['DELETE /audit'],
  )
})

const NAMED = (name: string, kind = 'SCALAR') => ({ kind, name, ofType: null })
const REQUIRED = (ofType: object) => ({ kind: 'NON_NULL', name: null, ofType })
const LIST = (ofType: object) => ({ kind: 'LIST', name: null, ofType })
const INTROSPECTION = {
  data: {
    __schema: {
      queryType: { name: 'RootQuery' },
      mutationType: { name: 'Mutation' },
      subscriptionType: null,
      types: [
        {
          ...{ kind: 'OBJECT', name: 'RootQuery', inputFields: null },
          fields: [
            { name: 'notes', args: [{ name: 'where', type: NAMED('NoteFilter', 'INPUT_OBJECT') }] },
          ],
        },
        {
          ...{ kind: 'OBJECT', name: 'Mutation', inputFields: null },
          fields: [
            {
              name: 'editNote',
              args: [
                { name: 'id', type: REQUIRED(NAMED('ID')) },
                { name: 'input', type: REQUIRED(NAMED('NoteInput', 'INPUT_OBJECT')) },
              ],
            },
          ],
        },
        // Not a root of this schema, whatever its name says.
        { kind: 'OBJECT', name: 'Query', fields: [{ name: 'decoy', args: [] }] },
        {
          ...{ kind: 'INPUT_OBJECT', name: 'NoteFilter', fields: null },
          inputFields: [
            { name: 'title', type: NAMED('String') },
            { name: 'and', type: LIST(REQUIRED(NAMED('NoteFilter', 'INPUT_OBJECT'))) },
            { name: 'owner', type: NAMED('OwnerFilter', 'INPUT_OBJECT') },
          ],
        },
        {
          ...{ kind: 'INPUT_OBJECT', name: 'OwnerFilter', fields: null },
          inputFields: [
            { name: 'id', type: NAMED('ID') },
            { name: 'notes', type: NAMED('NoteFilter', 'INPUT_OBJECT') },
          ],
        },
        {
          ...{ kind: 'INPUT_OBJECT', name: 'NoteInput', fields: null },
          inputFields: [{ name: 'ownerId', type: NAMED('ID') }],
        },
      ],
    },
  },
}

test('an introspection answer gives its root fields, each input cycle expanded once', () => {
  assert.deepEqual(parseGraphqlIntrospectionOperations(INTROSPECTION), [
    {
      ...{ opType: 'query', field: 'notes', paramRead: 'whole' },
      args: [
        'where',
        'where.title',
        'where.and',
        'where.owner',
        'where.owner.id',
        'where.owner.notes',
      ],
    },
    {
      ...{ opType: 'mutation', field: 'editNote', paramRead: 'whole' },
      args: ['id', 'input', 'input.ownerId'],
    },
  ])
  const types = [{ kind: 'OBJECT', name: 'Query', fields: [{ name: 'me' }] }]
  assert.deepEqual(parseGraphqlIntrospectionOperations({ data: { __schema: { types } } }), [
    { opType: 'query', field: 'me', args: [], paramRead: 'partial' },
  ])
  for (const other of [null, [], {}, { data: null }, { data: { __schema: { types: 'x' } } }])
    assert.deepEqual(parseGraphqlIntrospectionOperations(other), [])
})

test('a served introspection answer puts its operations and arguments on the path that answered it', t => {
  const { ledger, servedSpec, counts } = harness(t)
  const body = JSON.stringify(INTROSPECTION)
  servedSpec('/schema.json', body)
  assert.deepEqual(discoveredOps(ledger), [], 'a downloaded dump names no endpoint')
  assert.equal(counts.get('route_ledger.introspection_unplaced'), 1)
  servedSpec('/api/echo', body, 'POST')
  assert.deepEqual(discoveredOps(ledger), [], 'a REST route that echoes a schema serves none')
  assert.equal(counts.get('route_ledger.introspection_unplaced'), 2)
  servedSpec('/api/graphql', body, 'POST', 'gql:query:__schema')
  servedSpec('/api/graphql', body, 'POST', 'gql:query:__schema')
  assert.deepEqual(discoveredOps(ledger).toSorted(), [
    'POST /api/graphql#gql:mutation:editNote',
    'POST /api/graphql#gql:query:notes',
  ])
  const edit = ledger.coverage().operations.find(o => o.op.endsWith(':editNote'))
  assert.deepEqual([edit?.state, edit?.sources], ['unsent', ['served_spec']])
  const open = ledger
    .frontier()
    .find(i => i.kind === 'operation' && i.op.route.endsWith(':editNote'))
  assert.match(JSON.stringify(open), /"input\.ownerId"/)
})
