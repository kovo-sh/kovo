import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  HostCoverageLedger,
  type CoverageActor,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import {
  extractApiNamespace,
  extractRouteFamily,
} from '../src/server/core/coverage/obligation-priority.ts'
import { hasStaticAssetExtension } from '../src/server/core/discovery/harvest-route-class.ts'
import {
  discoveryEdge,
  registerRoutes,
  type RegisteredRoute,
} from './helpers/coverage-ledger-seed.ts'

const ORIGIN = 'https://app.test'
const ANON: CoverageActor = { role: 'anonymous', authenticated: false }
const MEMBER: CoverageActor = { role: 'member', authenticated: true }

const FAMILY_SET = ['authz', 'tenancy']
const newLedger = (): HostCoverageLedger =>
  new HostCoverageLedger({
    actors: [ANON, MEMBER],
    oracleFamiliesFor: () => FAMILY_SET,
    whiteBox: true,
  })

/** Guarded route (anonymous actor => tier 0 even for a GET); `[x]` segments carry a path slot. */
const route = (method: string, pathTemplate: string): RegisteredRoute => ({
  method,
  pathTemplate,
  guarded: true,
  paramSlots: [...pathTemplate.matchAll(/\[(\w+)\]/g)].map(m => ({
    name: m[1]!,
    location: 'path',
  })),
})

const V1 = '/api/v1/management'
const RESOURCES = [
  'action-classes',
  'attribute-classes',
  'contacts',
  'contact-attributes',
  'me',
  'people',
  'responses',
  'surveys',
  'webhooks',
  'teams',
]
/** Collection GET/POST + per-object GET/PUT/DELETE for 10 v1 resources, plus 2 v2 resources. */
const API_ROUTES: RegisteredRoute[] = [
  ...RESOURCES.flatMap(r => [
    route('GET', `${V1}/${r}`),
    route('POST', `${V1}/${r}`),
    route('GET', `${V1}/${r}/[${r.replace(/-(\w)/g, (_, c: string) => c.toUpperCase())}Id]`),
    route('PUT', `${V1}/${r}/[id]`),
    route('DELETE', `${V1}/${r}/[id]`),
  ]),
  route('GET', '/api/v2/management/responses'),
  route('PATCH', '/api/v2/management/responses/[responseId]'),
  route('GET', '/api/v2/management/contacts/bulk'),
]

const seed = (ledger: HostCoverageLedger, routes: readonly RegisteredRoute[]): number =>
  registerRoutes(ledger, { origin: ORIGIN, actors: [ANON, MEMBER], families: FAMILY_SET }, routes)

describe('static build assets never become coverage obligations', () => {
  test('coverage seeding uses the shared structural extension classifier (no path-word mounts)', () => {
    for (const p of [
      '/_next/static/chunks/main-abc.js',
      '/_next/static/css/app.css?v=3',
      '/static/js/bundle.mjs',
      '/assets/index-9f8e.js',
      '/assets/logo.avif',
      '/fonts/inter.woff2',
      '/img/logo.svg',
      '/favicon.ico',
      '/app.css.map',
    ])
      assert.equal(hasStaticAssetExtension(p), true, p)
    // Extension-less framework handlers and extension-bearing generated responses under any mount stay obligations.
    for (const p of [
      '/api/v1/users/foo.bar',
      '/rest/wikis/xwapp',
      '/static/about',
      '/static/report.pdf',
      '/assets/export.csv',
      '/_next/image?url=%2Fa.png&w=64',
      '/api/v1/management/surveys/[surveyId]',
      '/api/export.json',
      '/',
    ])
      assert.equal(hasStaticAssetExtension(p), false, p)
  })

  test('black-box discovery seeding skips static assets but keeps real API paths', () => {
    const ledger = newLedger()
    ledger.observeDiscoveryEdges([
      discoveryEdge(ORIGIN, 'GET', '/_next/static/chunks/main-abc.js'),
      discoveryEdge(ORIGIN, 'POST', '/api/v1/users/foo.bar'),
    ])
    const edge = (pathTemplate: string) => discoveryEdge(ORIGIN, 'GET', pathTemplate)
    ledger.observeDiscoveryEdges(
      [
        '/_next/static/chunks/main-abc.js?build=1',
        '/static/css/app.css',
        '/fonts/a.woff2',
        '/img/a.svg',
        '/rest/wikis/xwapp',
        '/static/report.pdf',
      ].map(edge),
    )
    const paths = new Set(ledger.frontier().pending.map(o => o.pathTemplate))
    assert.deepEqual(
      [...paths].sort(),
      ['/api/v1/users/foo.bar', '/rest/wikis/xwapp', '/static/report.pdf'],
      'an extension-bearing non-asset under a static mount is still owed coverage',
    )
    const snapshot = ledger.exportSnapshot()
    assert.equal(snapshot.seedsRejected, 0, 'a skipped asset is not a malformed seed')
    assert.equal(snapshot.staticAssetSeedsSkipped, 5, 'every static-asset skip is counted')
    assert.equal(ledger.exportSummary().staticAssetSeedsSkipped, 5)
    const resumed = HostCoverageLedger.hydrateFromSnapshot(JSON.parse(JSON.stringify(snapshot)), {
      actors: [ANON, MEMBER],
      oracleFamiliesFor: () => ['authz', 'tenancy'],
    })
    assert.equal(resumed.exportSnapshot().staticAssetSeedsSkipped, 5, 'the counter survives resume')
    const { staticAssetSeedsSkipped: _dropped, ...legacy } = snapshot
    const fromLegacy = HostCoverageLedger.hydrateFromSnapshot(JSON.parse(JSON.stringify(legacy)), {
      actors: [ANON, MEMBER],
      oracleFamiliesFor: () => ['authz', 'tenancy'],
    })
    assert.equal(fromLegacy.exportSnapshot().staticAssetSeedsSkipped, 0)
    resumed.dispose()
    fromLegacy.dispose()
    ledger.dispose()
  })
})

describe('route family and namespace', () => {
  test('object-id segments collapse into the resource family; namespaces stratify API versions', () => {
    assert.equal(extractRouteFamily(`${V1}/surveys/[surveyId]`, undefined), `${V1}/surveys`)
    assert.equal(extractRouteFamily(`${V1}/surveys`, undefined), `${V1}/surveys`)
    assert.equal(extractRouteFamily('/items/:id/notes/{noteId}', undefined), '/items/notes')
    assert.equal(extractRouteFamily('/items/42', undefined), '/items')
    assert.equal(
      extractRouteFamily('/items/3f2b8c1e-0d4a-4c6b-9e2f-1a2b3c4d5e6f/', undefined),
      '/items',
    )
    assert.equal(extractApiNamespace(`${V1}/surveys/[surveyId]`, undefined), '/api/v1')
    assert.equal(extractApiNamespace('/api/v2/management/responses', undefined), '/api/v2')
    assert.equal(extractApiNamespace('/rest/wikis/xwapp', undefined), '/rest')
    assert.equal(extractApiNamespace('/graphql', undefined), '/graphql')
    assert.equal(extractApiNamespace('/', undefined), '/')
  })
})

describe('the rendered frontier is ordered by (tier, key) only', () => {
  test('attempt history and registration order never reorder rows', () => {
    const routes = [...API_ROUTES, route('GET', '/public/page')]
    const ledger = newLedger()
    const reversed = newLedger()
    seed(ledger, routes)
    seed(reversed, [...routes].reverse())
    const order = (l: HostCoverageLedger) => l.frontier().pending.map(o => [o.tier, o.key] as const)
    const before = order(ledger)
    assert.equal(before.length, routes.length * 2 * FAMILY_SET.length, 'every row is listed')
    assert.deepEqual(
      before,
      [...before].sort((a, b) => a[0] - b[0] || (a[1] < b[1] ? -1 : 1)),
    )
    assert.deepEqual(order(reversed), before)
    ledger.settle(before[0]![1], 'open', 'no_diff', null)
    assert.deepEqual(order(ledger), before, 'an attempted open row keeps its place')
    ledger.settle(before[1]![1], 'blocked_missing_prereq', 'no_attacker_tenant', null)
    ledger.settle(before[2]![1], 'enforced_control', 'denied', null)
    assert.deepEqual(order(ledger), [before[0], ...before.slice(3)])
    assert.deepEqual(
      ledger.frontier().blocked.map(o => o.key),
      [before[1]![1]],
    )
    ledger.dispose()
    reversed.dispose()
  })
})
