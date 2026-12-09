import assert from 'node:assert/strict'
import { test } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  ingestDeclaredApiSurfaceAsync,
  runPhase0Recon,
} from '../src/server/discovery/providers/phase0-recon.ts'
import {
  makeLabGrant,
  makeStore,
  setupApprovedRun,
  startHttpFixture,
  withEnv,
} from './v4-tier-helpers.ts'

test('Phase-0 keeps nested route templates out of outgoing HTTP requests', async t => {
  const template = '/api/orgs/:orgId/projects/:projectId'
  const fixture = await startHttpFixture(t, (req, _body, res) => {
    switch (req.url) {
      case '/':
        res
          .writeHead(200, { 'content-type': 'text/html' })
          .end('<script src="/client.js"></script>')
        break
      case '/client.js':
        res.writeHead(200, { 'content-type': 'application/javascript' }).end(`fetch('${template}')`)
        break
      case '/api/orgs':
        res
          .writeHead(200, { 'content-type': 'application/json' })
          .end('[{"id":1},{"id":2},{"id":3}]')
        break
      default:
        res.writeHead(404).end()
    }
  })
  const { storage } = makeStore(t, 'kovo-phase0-template-')
  const { runId, run } = await setupApprovedRun(storage, { seeds: [fixture.origin], tier: 2 })
  const result = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
    runPhase0Recon({
      storage,
      runId,
      scopeRevision: run.scopeRevision,
      tier: 2,
      origins: [fixture.origin],
      broker: new RequestBroker(),
      grant: makeLabGrant(fixture.origin),
      signal: AbortSignal.timeout(5_000),
    }),
  )

  assert.ok(fixture.requests.some(req => req.method === 'GET' && req.url === '/api/orgs'))
  assert.ok(
    storage
      .listEndpoints(runId, { origin: fixture.origin, limit: 200 })
      .some(endpoint => endpoint.method === 'GET' && endpoint.pathTemplate === template),
  )
  assert.deepEqual(
    fixture.requests.filter(req => req.url.split('?')[0]!.includes(':')),
    [],
  )
  assert.deepEqual(
    result.truncations?.find(entry => entry.category === 'template_probe_ids'),
    {
      category: 'template_probe_ids',
      cap: 2,
      observed: 3,
      dropped: 1,
    },
  )
})

test('declared GraphQL SDL without usable root fields is counted in the run events', async t => {
  const origin = 'https://api.example.test'
  const { storage } = makeStore(t, 'kovo-phase0-sdl-')
  const { runId, run } = await setupApprovedRun(storage, { seeds: [origin] })
  storage.upsertProjectSpecRaw(run.projectId, {
    name: 'incomplete.graphql',
    kind: 'graphql',
    origin,
    content: 'type Query {',
  })
  storage.upsertProjectSpecRaw(run.projectId, {
    name: 'complete.graphql',
    kind: 'graphql',
    origin,
    content: 'type Query { status: String }',
  })

  const result = await ingestDeclaredApiSurfaceAsync({
    storage,
    runId,
    scopeRevision: run.scopeRevision,
    origin,
  })

  assert.equal(result.graphqlCatalogs?.length, 1)
  const events = storage
    .eventsAfter(runId, 0, 100)
    .filter(event => event.kind === 'phase0.graphql_sdl_skipped')
  assert.deepEqual(
    events.map(event => event.detail),
    [{ origin, parseErrors: 0, withoutRootFields: 1 }],
  )
})
