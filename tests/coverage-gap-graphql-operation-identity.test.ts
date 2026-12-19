import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import { buildCoverageGapReport } from '../src/server/discovery/audit/coverage-gaps.ts'
import { endpoints } from '../src/server/storage/schema.ts'
import type { Store } from '../src/server/store.ts'
import { makeStore } from './v4-tier-helpers.ts'

// Declared-surface persists SDL root fields as one `POST /graphql#gql:<kind>:<field>` row per operation next to the
// shared `POST /graphql` transport row. Coverage-gap accounting must keep the operation identity: one transport
// exchange is not evidence that every declared operation was exercised.
const ORIGIN = 'https://target.example.test'

function seedRun(storage: Store): { runId: string; assignmentId: string } {
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'GraphQL op identity',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'graphql op identity',
    sourceMode: 'public',
    capabilityTier: 2,
    budgetUsd: 10,
    budgetRequests: 50,
    maxRpsPerOrigin: 5,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
  const asset = storage.run(runId).candidates[0]!
  storage.command({
    requestId: randomUUID(),
    runId,
    action: 'scope',
    expectedScopeRevision: 0,
    assetIds: [asset.id],
    consent: true,
    capabilityTier: 2,
  })
  const worker = storage.makeWorker(storage.run(runId), 'investigation', asset, 'Probe', 'gql')
  return { runId, assignmentId: worker.id }
}

function addEndpoint(storage: Store, runId: string, method: string, pathTemplate: string): void {
  const now = Date.now()
  storage.db
    .insert(endpoints)
    .values({
      id: randomUUID(),
      runId,
      scopeRevision: 1,
      origin: ORIGIN,
      method,
      pathTemplate,
      source: 'repo_ast',
      createdAt: now,
      updatedAt: now,
    })
    .run()
}

function addExchange(
  storage: Store,
  run: { runId: string; assignmentId: string },
  method: string,
  path: string,
  reqBodyText?: string,
) {
  storage.recordExchange({
    ...run,
    scopeRevision: 1,
    origin: ORIGIN,
    finalOrigin: ORIGIN,
    redirectOrigins: [ORIGIN],
    method,
    pathAndQuery: path,
    status: 200,
    mediaType: 'application/json',
    reqHeaders: {},
    respHeaders: {},
    body: '{"data":{"__schema":{}}}',
    durationMs: 5,
    ...(reqBodyText === undefined
      ? {}
      : { reqBody: { text: reqBodyText, wireBytes: reqBodyText.length, truncated: false } }),
  })
}

function seedDeclaredGraphqlSurface(storage: Store, runId: string): void {
  addEndpoint(storage, runId, 'POST', '/graphql')
  addEndpoint(storage, runId, 'POST', '/graphql#gql:mutation:createWidget')
  addEndpoint(storage, runId, 'POST', '/graphql#gql:mutation:deleteWidget')
}

const uncoveredRoutes = (storage: Store, runId: string): string[] =>
  buildCoverageGapReport(storage, runId)
    .gaps.filter(g => g.kind === 'uncovered_routes')
    .map(g => g.route ?? '')
    .sort()

describe('coverage-gap GraphQL operation identity', () => {
  test('one transport exchange does not mark every declared GraphQL operation covered', t => {
    const { storage } = makeStore(t, 'kovo-cov-gql-one-')
    const run = seedRun(storage)
    seedDeclaredGraphqlSurface(storage, run.runId)
    addExchange(storage, run, 'POST', '/graphql')
    storage.flushNow()
    assert.deepEqual(uncoveredRoutes(storage, run.runId), [
      'POST /graphql#gql:mutation:createWidget',
      'POST /graphql#gql:mutation:deleteWidget',
    ])
  })

  test('with no exchange every declared GraphQL operation is its own gap (no dedupe collapse)', t => {
    const { storage } = makeStore(t, 'kovo-cov-gql-none-')
    const run = seedRun(storage)
    seedDeclaredGraphqlSurface(storage, run.runId)
    storage.flushNow()
    assert.deepEqual(uncoveredRoutes(storage, run.runId), [
      'POST /graphql',
      'POST /graphql#gql:mutation:createWidget',
      'POST /graphql#gql:mutation:deleteWidget',
    ])
  })

  test('clean twin: a decoded GraphQL mutation exchange covers exactly its own operation row', t => {
    const { storage } = makeStore(t, 'kovo-cov-gql-op-')
    const run = seedRun(storage)
    seedDeclaredGraphqlSurface(storage, run.runId)
    const doc = 'mutation { createWidget(name: "a") { id } }'
    addExchange(storage, run, 'POST', '/graphql', JSON.stringify({ query: doc }))
    storage.flushNow()
    assert.deepEqual(uncoveredRoutes(storage, run.runId), [
      'POST /graphql#gql:mutation:deleteWidget',
    ])
  })

  test('clean twin: distinct REST routes keep distinct gaps and a matching exchange still covers its route', t => {
    const { storage } = makeStore(t, 'kovo-cov-gql-rest-')
    const run = seedRun(storage)
    addEndpoint(storage, run.runId, 'POST', '/widgets')
    addEndpoint(storage, run.runId, 'POST', '/gadgets')
    addExchange(storage, run, 'POST', '/widgets')
    storage.flushNow()
    assert.deepEqual(uncoveredRoutes(storage, run.runId), ['POST /gadgets'])
  })
})
