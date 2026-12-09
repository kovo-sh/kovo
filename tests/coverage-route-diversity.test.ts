import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  HostCompletionGate,
  HostCoverageLedger,
  type CoverageActor,
  type CoverageWorkItem,
  type RouteSurfaceSeed,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import {
  computeObligationRiskScore,
  extractApiNamespace,
  extractRouteFamily,
  orderObligationsByDiversity,
  selectDiverseNextObligation,
  type PrioritizedObligation,
} from '../src/server/core/coverage/obligation-priority.ts'
import { hasStaticAssetExtension } from '../src/server/core/discovery/harvest-route-class.ts'

const ORIGIN = 'https://app.test'
const ANON: CoverageActor = { role: 'anonymous', authenticated: false }
const MEMBER: CoverageActor = { role: 'member', authenticated: true }

const newLedger = (opts: { dynamicDiscovery?: boolean } = {}): HostCoverageLedger =>
  new HostCoverageLedger({
    actors: [ANON, MEMBER],
    oracleFamiliesFor: () => ['authz', 'tenancy'],
    whiteBox: true,
    dynamicDiscovery: opts.dynamicDiscovery ?? false,
  })

/** Guarded route (anonymous actor => tier 0 even for a GET); `[x]` segments carry a path slot. */
const route = (method: string, pathTemplate: string): RouteSurfaceSeed => ({
  method,
  pathTemplate,
  sourceFile: 'src/app/api/route.ts',
  guardChain: ['requireSession'],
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
const API_ROUTES: RouteSurfaceSeed[] = [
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
const FAMILIES = new Set(API_ROUTES.map(r => extractRouteFamily(r.pathTemplate, undefined)))

const claimedObligation = (w: CoverageWorkItem | null) => {
  assert.equal(w?.kind, 'obligation')
  if (w?.kind !== 'obligation') throw new Error('unreachable')
  return w.obligation
}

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
      '/rest/wikis/xwiki',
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

  test('Route-IR and black-box discovery seeding skip static assets but keep real API paths', () => {
    const ledger = newLedger({ dynamicDiscovery: true })
    ledger.seedRouteIr(ORIGIN, [
      route('GET', '/_next/static/chunks/main-abc.js'),
      route('POST', '/api/v1/users/foo.bar'),
    ])
    const edge = (pathTemplate: string) => ({
      species: `endpoint|${pathTemplate}`,
      source: 'GET /',
      origin: ORIGIN,
      pathTemplate,
      method: 'GET',
    })
    ledger.observeDiscoveryEdges(
      [
        '/_next/static/chunks/main-abc.js?build=1',
        '/static/css/app.css',
        '/fonts/a.woff2',
        '/img/a.svg',
        '/rest/wikis/xwiki',
        '/static/report.pdf',
      ].map(edge),
    )
    const paths = new Set(ledger.frontier().pending.map(o => o.pathTemplate))
    assert.deepEqual(
      [...paths].sort(),
      ['/api/v1/users/foo.bar', '/rest/wikis/xwiki', '/static/report.pdf'],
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

describe('route family, namespace, and structural risk', () => {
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
    assert.equal(extractApiNamespace('/rest/wikis/xwiki', undefined), '/rest')
    assert.equal(extractApiNamespace('/graphql', undefined), '/graphql')
    assert.equal(extractApiNamespace('/', undefined), '/')
  })

  test('parameterized / mutating routes outrank collection GETs; path words carry no risk', () => {
    const risk = (method: string, pathTemplate: string) =>
      computeObligationRiskScore({ method, pathTemplate })
    assert.ok(risk('PUT', `${V1}/surveys/[id]`) > risk('GET', `${V1}/surveys/[id]`))
    assert.ok(risk('GET', `${V1}/surveys/[id]`) > risk('GET', `${V1}/surveys`))
    assert.ok(risk('POST', `${V1}/surveys`) > risk('GET', `${V1}/surveys`))
    assert.equal(risk('GET', `${V1}/surveys`), risk('GET', '/settings/profile'))
    assert.equal(risk('PATCH', '/graphql'), risk('PATCH', '/settings/profile'))
  })
})

describe('HostCompletionGate hands concurrent workers distinct route families', () => {
  test('concurrent claims spread across every family before any family gets a second worker', () => {
    const ledger = newLedger()
    ledger.seedRouteIr(ORIGIN, API_ROUTES)
    assert.ok(FAMILIES.size >= 10)
    const gate = new HostCompletionGate(ledger)
    const claims = Array.from({ length: FAMILIES.size }, (_, i) =>
      claimedObligation(gate.claim(`w${i}`)),
    )
    const families = claims.map(o => extractRouteFamily(o.pathTemplate, undefined))
    assert.equal(new Set(families).size, FAMILIES.size, 'one worker per route family')
    assert.ok(
      claims.filter(o => o.pathTemplate.includes('action-classes')).length === 1,
      'the alphabetically first family gets exactly one worker',
    )
    // The first two claims already span both API versions (namespace stratification).
    assert.notEqual(
      extractApiNamespace(claims[0]!.pathTemplate, undefined),
      extractApiNamespace(claims[1]!.pathTemplate, undefined),
    )
    // Within each family the handed-out row is a top-risk (parameterized and/or mutating) one: a collection GET is
    // only handed out first when its family has nothing else.
    for (const o of claims) {
      const familyRisks = ledger
        .frontier()
        .pending.filter(
          p =>
            extractRouteFamily(p.pathTemplate, undefined) ===
            extractRouteFamily(o.pathTemplate, undefined),
        )
        .map(p => computeObligationRiskScore(p))
      assert.equal(computeObligationRiskScore(o), Math.max(...familyRisks))
    }
    // One more worker: every family holds a lease, so it may share one — but never re-takes a leased row.
    const extra = claimedObligation(gate.claim('w-extra'))
    assert.ok(!claims.some(o => o.key === extra.key))
    gate.dispose()
    ledger.dispose()
  })

  test('a worker re-claiming after a settle avoids families a sibling still holds', () => {
    const ledger = new HostCoverageLedger({
      actors: [MEMBER],
      oracleFamiliesFor: () => ['authz'],
      whiteBox: true,
      dynamicDiscovery: false,
    })
    ledger.seedRouteIr(
      ORIGIN,
      ['a', 'b', 'c'].flatMap(f => [route('POST', `/api/${f}`), route('PUT', `/api/${f}/[id]`)]),
    )
    const gate = new HostCompletionGate(ledger)
    const w1 = claimedObligation(gate.claim('w1'))
    const w2 = claimedObligation(gate.claim('w2'))
    // Both siblings' attempts settle non-terminal (parked) while they keep working their family (claims held).
    ledger.settle(w1.key, 'open', 'missing_host_victim_canary', null)
    ledger.settle(w2.key, 'open', 'missing_host_victim_canary', null)
    const w3 = claimedObligation(gate.claim('w3'))
    ledger.settle(w3.key, 'enforced_control', 'denied', null)
    // Every family now has one attempt; the alphabetically first remaining row is in a leased family.
    const next = extractRouteFamily(claimedObligation(gate.claim('w3')).pathTemplate, undefined)
    const leased = [w1, w2].map(o => extractRouteFamily(o.pathTemplate, undefined))
    assert.ok(!leased.includes(next), `${next} is leased by a sibling`)
    assert.equal(next, extractRouteFamily(w3.pathTemplate, undefined))
    gate.dispose()
    ledger.dispose()
  })

  test('a single worker advancing through settles rotates families round-robin by attempt history', () => {
    const ledger = newLedger()
    ledger.seedRouteIr(ORIGIN, API_ROUTES)
    const gate = new HostCompletionGate(ledger)
    const seen: string[] = []
    for (let i = 0; i < FAMILIES.size; i++) {
      const o = claimedObligation(gate.claim('w1'))
      seen.push(extractRouteFamily(o.pathTemplate, undefined))
      ledger.settle(o.key, 'enforced_control', 'denied', null)
    }
    assert.equal(
      new Set(seen).size,
      FAMILIES.size,
      'no family is re-hit before every family is tried',
    )
    gate.dispose()
    ledger.dispose()
  })

  test('the rendered frontier interleaves families within a tier and keeps tier order', () => {
    const ledger = newLedger()
    ledger.seedRouteIr(ORIGIN, [...API_ROUTES, route('GET', '/public/page')])
    const pending = ledger.frontier().pending
    const head = pending
      .slice(0, FAMILIES.size)
      .map(o => extractRouteFamily(o.pathTemplate, undefined))
    assert.equal(new Set(head).size, FAMILIES.size)
    const tiers = pending.map(o => o.tier)
    assert.deepEqual(
      tiers,
      [...tiers].sort((a, b) => a - b),
    )
    const items = ledger.openWork().flatMap(w => (w.kind === 'obligation' ? [w.obligation] : []))
    assert.equal(
      new Set(items.slice(0, FAMILIES.size).map(o => o.pathTemplate)).size,
      FAMILIES.size,
    )
    ledger.dispose()
  })

  test('selectDiverseNextObligation / orderObligationsByDiversity are deterministic and tier-first', () => {
    const row = (
      key: string,
      method: string,
      pathTemplate: string,
      tier: 0 | 1 | 2 = 0,
      attempts = 0,
    ): PrioritizedObligation => ({ key, method, pathTemplate, tier, attempts })
    const rows = [
      row('a', 'GET', '/api/v1/a'),
      row('b', 'DELETE', '/api/v1/a/[id]'),
      row('c', 'GET', '/api/v1/b/[id]'),
      row('d', 'POST', '/api/v1/c', 1),
    ]
    assert.equal(selectDiverseNextObligation(rows, rows, [])?.key, 'b')
    assert.equal(
      selectDiverseNextObligation(rows, rows, [rows[1]!])?.key,
      'c',
      'leased family skipped',
    )
    assert.equal(selectDiverseNextObligation([], rows, []), undefined)
    const ordered = orderObligationsByDiversity(rows).map(r => r.key)
    assert.deepEqual(ordered, ['b', 'c', 'a', 'd'])
    assert.deepEqual(
      orderObligationsByDiversity([...rows].reverse()).map(r => r.key),
      ordered,
    )
  })
})

describe('model route-family ranks (llm-route-triage) drive within-tier claim order', () => {
  const RANKED = [`${V1}/webhooks`, `${V1}/teams`, `${V1}/surveys`]
  const ranksOf = (families: readonly string[]) => new Map(families.map((f, i) => [f, i]))

  test('ranked families are served first (beating alphabetical and structural tie-breaks) without pileup', () => {
    const ledger = newLedger()
    ledger.seedRouteIr(ORIGIN, API_ROUTES)
    const gate = new HostCompletionGate(ledger)
    try {
      gate.setFamilyPriorityRanks(ranksOf(RANKED))
      const first = ['w1', 'w2', 'w3'].map(w =>
        extractRouteFamily(claimedObligation(gate.claim(w)).pathTemplate, undefined),
      )
      assert.deepEqual(first, RANKED, 'rank 0, 1, 2 families claimed first, one worker each')
      // Rank 0 is still leased by w1: the 4th concurrent worker goes to the next unleased ranked/unranked family.
      const fourth = extractRouteFamily(claimedObligation(gate.claim('w4')).pathTemplate, undefined)
      assert.ok(!RANKED.includes(fourth), 'no second worker piles onto a leased ranked family')
      assert.ok(FAMILIES.has(fourth))
      // The rendered frontier lists rows in rank order too (ledger-level ranks).
      const head = ledger.frontier().pending.slice(0, 3)
      assert.deepEqual(
        head.map(o => extractRouteFamily(o.pathTemplate, undefined)),
        RANKED,
      )
    } finally {
      gate.dispose()
      ledger.dispose()
    }
  })

  test('without ranks the structural order is unchanged; the model rank outranks the keyword tier', () => {
    const rows: PrioritizedObligation[] = [
      { key: 'a', method: 'GET', pathTemplate: '/api/v1/a', tier: 0, attempts: 0 },
      { key: 'b', method: 'GET', pathTemplate: '/api/v1/b', tier: 1, attempts: 0 },
      { key: 'c', method: 'GET', pathTemplate: '/api/v1/c', tier: 0, attempts: 0 },
    ]
    assert.equal(selectDiverseNextObligation(rows, rows, [])?.key, 'a')
    const ranks = ranksOf(['/api/v1/b', '/api/v1/c'])
    assert.equal(
      selectDiverseNextObligation(rows, rows, [], ranks)?.key,
      'b',
      'rank-0 b beats tier-0 c and unranked a',
    )
    assert.equal(
      selectDiverseNextObligation([rows[0]!, rows[2]!], rows, [], ranks)?.key,
      'c',
      'ranked c beats unranked a',
    )
    assert.deepEqual(
      orderObligationsByDiversity(rows, rows, ranks).map(o => o.key),
      ['b', 'c', 'a'],
      'model rank order (ranked before unranked), keyword tier only breaks unranked ties',
    )
  })
})
