import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import { normalizePathTemplate } from '../src/server/core/url/path-shape.ts'
import {
  canonicalRoute,
  erasedRoute,
  kernelRoute,
  matchesTemplate,
} from '../src/server/core/url/route-shape.ts'
import {
  buildCoverageGapReport,
  formatCoverageGapMarkdown,
} from '../src/server/discovery/audit/coverage-gaps.ts'
import { endpoints } from '../src/server/storage/schema.ts'
import type { Store } from '../src/server/store.ts'
import { makeStore } from './v4-tier-helpers.ts'

const ORIGIN = 'https://target.example.test'

const KERNEL_CASES = [
  '/',
  '',
  '/orgs/42/items/99',
  '/orgs/{orgId}/items/:itemId',
  '/catalog/{section}/:page',
  '/docs/123e4567-e89b-12d3-a456-426614174000/',
  '//a///b/0123456789abcdef0123?x=1#frag',
  '/users/[slug]/<int:id>/*',
  '/page#next-action:abc123',
]

describe('route shape views', () => {
  test('kernel view is byte-identical to the untouched kernel normalizer', () => {
    for (const p of KERNEL_CASES) assert.equal(kernelRoute(p), normalizePathTemplate(p), p)
  })

  test('canonical keeps param names; erased folds every placeholder to {id}', () => {
    assert.equal(canonicalRoute('/catalog/{section}/:page'), '/catalog/{section}/:page')
    assert.equal(erasedRoute('/catalog/{section}/:page'), '/catalog/{id}/{id}')
    assert.equal(canonicalRoute('/orgs/{orgId}/items/42?x=1'), '/orgs/{orgId}/items/{id}')
    assert.equal(canonicalRoute('/users/[slug]/<int:id>//'), '/users/[slug]/<int:id>')
    assert.equal(erasedRoute('/users/[slug]/<int:id>'), '/users/{id}/{id}')
  })

  test('matchesTemplate joins placeholder segments to one non-empty concrete segment', () => {
    assert.equal(matchesTemplate('/orgs/{orgId}/items/:itemId', '/orgs/42/items/99'), true)
    assert.equal(matchesTemplate('/orgs/[org]/items/<id>', '/orgs/acme/items/x?y=1'), true)
    assert.equal(matchesTemplate('/files/*', '/files/readme'), true)
    assert.equal(matchesTemplate('/items/42', '/items/43'), true)
    assert.equal(matchesTemplate('/orgs/{orgId}/items/:itemId', '/orgs/42/items'), false)
    assert.equal(matchesTemplate('/orgs/{orgId}/items/:itemId', '/orgs/42/users/99'), false)
    assert.equal(matchesTemplate('/orgs/{orgId}', '/orgs/42/items/99'), false)
    assert.equal(matchesTemplate('/Orgs/{orgId}', '/orgs/42'), false)
  })
})

function seedRun(storage: Store): { runId: string; assignmentId: string } {
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Template join',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'template join',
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
  const worker = storage.makeWorker(storage.run(runId), 'investigation', asset, 'Probe', 'join')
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
      source: 'openapi',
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
    body: '{}',
    durationMs: 5,
  })
}

describe('coverage-gap template join', () => {
  test('templated routes join concrete exchanges: zero false uncovered_routes, counter emitted', t => {
    const { storage } = makeStore(t, 'kovo-route-shape-')
    const run = seedRun(storage)
    addEndpoint(storage, run.runId, 'GET', '/orgs/{orgId}/items/{itemId}')
    addEndpoint(storage, run.runId, 'GET', '/catalog/{section}/:page')
    addEndpoint(storage, run.runId, 'DELETE', '/orgs/{orgId}/items/{itemId}')
    // Same route in another placeholder spelling (e.g. code vs OpenAPI source): one gap, not two.
    addEndpoint(storage, run.runId, 'DELETE', '/orgs/:orgId/items/[itemId]')
    addExchange(storage, run, 'GET', '/orgs/42/items/99?expand=1')
    addExchange(storage, run, 'GET', '/catalog/books/3')
    storage.flushNow()

    const report = buildCoverageGapReport(storage, run.runId)
    const uncovered = report.gaps.filter(g => g.kind === 'uncovered_routes')
    // The DELETE template never ran (method-scoped join): the only honest gap.
    assert.deepEqual(
      uncovered.map(g => g.route),
      ['DELETE /orgs/{orgId}/items/{itemId}'],
    )
    assert.deepEqual(report.counters, { 'coverage.template_join.matched': 2 })
    assert.match(formatCoverageGapMarkdown(report), /`coverage\.template_join\.matched`=2/)
  })

  test('waf_blocked classifies by status / Retry-After, not vendor vocabulary', t => {
    const { storage } = makeStore(t, 'kovo-route-shape-waf-')
    const run = seedRun(storage)
    const exchange = (status: number, respHeaders: Record<string, string>, body: string) =>
      storage.recordExchange({
        ...run,
        scopeRevision: 1,
        origin: ORIGIN,
        finalOrigin: ORIGIN,
        redirectOrigins: [ORIGIN],
        method: 'GET',
        pathAndQuery: '/x',
        status,
        mediaType: 'text/html',
        reqHeaders: {},
        respHeaders,
        body,
        durationMs: 5,
      })
    exchange(403, { server: 'cloudflare' }, 'Access denied by Cloudflare')
    storage.flushNow()
    assert.equal(buildCoverageGapReport(storage, run.runId).countsByKind.waf_blocked, 0)
    exchange(503, { 'Retry-After': '30' }, 'busy')
    storage.flushNow()
    const blocked = buildCoverageGapReport(storage, run.runId).gaps.find(
      g => g.kind === 'waf_blocked',
    )
    assert.deepEqual(blocked?.sampleStatuses, [503])
  })

  test('per-origin gaps key on structured event kinds, never on English message text', t => {
    const { storage } = makeStore(t, 'kovo-route-shape-kinds-')
    const run = seedRun(storage)
    storage.setEnvironmentMode(storage.run(run.runId), 'staging_isolated')
    const detail = { origin: ORIGIN }
    const decoys = [
      'auth failed: session expired',
      'waf_blocked 429 rate_limit captcha',
      'prod_readonly refused',
      'oob unreachable',
    ]
    for (const message of decoys) storage.event(run.runId, 'agent.note', message, detail)
    storage.event(run.runId, 'v9.state_change_denied', 'v9 state change denied', detail)
    storage.flushNow()
    const quiet = buildCoverageGapReport(storage, run.runId).countsByKind
    assert.deepEqual(
      [quiet.auth_failed, quiet.waf_blocked, quiet.prod_readonly_skipped, quiet.oob_unreachable],
      [0, 0, 0, 0],
    )

    storage.setEnvironmentMode(storage.run(run.runId), 'prod_readonly')
    storage.event(
      run.runId,
      'broker.persona_auth.degraded',
      'Persona session confirmed dead.',
      detail,
    )
    storage.event(run.runId, 'broker.target_throttled', 'Target returned HTTP 429.', detail)
    storage.event(run.runId, 'scope.denied', 'refused', { ...detail, code: 'readonly_environment' })
    storage.event(run.runId, 'broker.denied', 'refused', {
      ...detail,
      reasonCode: 'readonly_environment',
    })
    storage.event(run.runId, 'canary.stage_degraded', 'Advisory stage degraded.', detail)
    storage.flushNow()
    const report = buildCoverageGapReport(storage, run.runId)
    const byKind = (kind: string) =>
      report.gaps.filter(g => g.kind === kind).map(g => [g.origin, g.count, g.eventIds.length])
    assert.deepEqual(byKind('auth_failed'), [[ORIGIN, 1, 1]])
    assert.deepEqual(byKind('waf_blocked'), [[ORIGIN, 1, 1]])
    assert.deepEqual(
      byKind('prod_readonly_skipped'),
      [[ORIGIN, 2, 2]],
      'reasonCode-keyed broker.denied + v9 denial; the unemitted scope.denied code shape never counts',
    )
    assert.deepEqual(byKind('oob_unreachable'), [[ORIGIN, 1, 1]])
  })
})
