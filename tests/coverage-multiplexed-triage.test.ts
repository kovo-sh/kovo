/**
 * R13 hop-3 Rung-1 guard (<5s): multiplexed RPC wire templates reach the host coverage ledger, triage, and the
 * parallel claim wave.
 *   (a) `seedFromProjection` seeds every multiplexed (`#next-action:` / `#gql:` / `#trpc:`) projected wire template, so
 *       those families have open obligations (before: route IR + sink hypotheses only, multiplexed families invisible);
 *   (b) concrete ids (25-char CUIDs, ULIDs) collapse through the canonical route normalizer into one family, and the
 *       route-IR static Server Action symbol (`#action:<export>`) is a `next-action` operation, not a REST page POST;
 *   (c) an initial 5-lane claim wave spreads across REST and multiplexed protocols even when the model ranks every
 *       REST family first.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { buildCompactRouteCatalog } from '../src/server/core/coverage/llm-route-triage.ts'
import {
  detectOperationProtocol,
  extractRouteFamily,
  normalizeRouteShape,
  selectDiverseNextObligation,
  type PrioritizedObligation,
} from '../src/server/core/coverage/obligation-priority.ts'
import type { RuntimeWireTemplate } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createRuntimeCoverageBinding,
  coverageFrontierTemplates,
  ledgerTemplatePath,
} from '../src/server/engine/runtime-coverage-binding.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'

const ORIGIN = 'http://app.test'
const CUID = 'cm1234567890abcdefghijklm'
const ULID = '01HZX3K9QJ7Y2M4N6P8R0T1V3W'
const ACTION_ID = '7f3a9c1e5b2d4f6a8c0e1b3d5f7a9c2e4b6d8f0a'
const TEAMS = `/environments/${CUID}/settings/teams`
const ACTION_FAMILY = '/environments/settings/teams#next-action'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

/** Mutating REST routes in distinct families (all tier 0, like the multiplexed POSTs). */
const REST_PATHS = ['/api/v1/a', '/api/v1/b', '/api/v1/c', '/api/v1/d', '/api/v1/e', '/api/v1/f']
const restRecord = (path: string) => ({
  opKey: `http:POST ${path}`,
  method: 'POST',
  pathTemplate: path,
  sourceFile: `app${path}.ts`,
  guardChain: [],
})
const STATIC_ACTION_RECORD = {
  opKey: 'next:POST /environments/[environmentId]/settings/teams#action:removeTeam',
  method: 'POST',
  pathTemplate: '/environments/[environmentId]/settings/teams',
  sourceFile: 'app/environments/teams/actions.ts',
  guardChain: [],
}

const TEMPLATES: readonly RuntimeWireTemplate[] = [
  { method: 'GET', pathTemplate: '/api/v1/a' },
  { method: 'POST', pathTemplate: TEAMS, opId: `POST ${TEAMS}#next-action:${ACTION_ID}` },
  { method: 'POST', pathTemplate: '/graphql', opId: 'gql:mutation:deleteItem' },
  { method: 'POST', pathTemplate: '/api/trpc/team.delete', opId: 'trpc:team.delete' },
]

function seededBinding() {
  const dir = mkdtempSync(join(tmpdir(), 'multiplexed-triage-'))
  dirs.push(dir)
  const records = [...REST_PATHS.map(restRecord), STATIC_ACTION_RECORD]
  writeFileSync(join(dir, 'route-ir.json'), JSON.stringify({ records }))
  writeFileSync(join(dir, 'sink-hypotheses.json'), JSON.stringify({ hypotheses: [] }))
  const counters: Record<string, number> = {}
  const binding = createRuntimeCoverageBinding({
    origin: ORIGIN,
    personas: [
      { id: 'alice', authenticated: true },
      { id: 'anonymous', authenticated: false },
    ],
    whiteBox: true,
    factLog: { getExchange: () => undefined, orderedExchanges: () => [] } as unknown as HostFactLog,
    bump: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
  })
  after(() => binding.dispose())
  binding.seedFromProjection(
    { dir, routeIr: {}, sourceModules: null },
    {
      templates: TEMPLATES.map(t => ({ ...t, sources: ['captured' as const], personas2xx: [] })),
    },
  )
  return { binding, counters, dir }
}

const familyOf = (o: Pick<PrioritizedObligation, 'pathTemplate'>) =>
  extractRouteFamily(o.pathTemplate, undefined)
const protocolOf = (o: Pick<PrioritizedObligation, 'pathTemplate'>) =>
  detectOperationProtocol(o.pathTemplate, undefined)

describe('multiplexed wire templates seed the host coverage ledger', () => {
  test('canonical ids collapse into one family; #action: / #graphql: are multiplexed operations', () => {
    assert.equal(normalizeRouteShape(TEAMS), '/environments/{id}/settings/teams')
    assert.equal(normalizeRouteShape(`/items/${ULID}`), '/items/{id}')
    assert.equal(extractRouteFamily(TEAMS, `next-action:${ACTION_ID}`), ACTION_FAMILY)
    assert.equal(
      extractRouteFamily(
        '/environments/[environmentId]/settings/teams#action:removeTeam',
        undefined,
      ),
      ACTION_FAMILY,
    )
    assert.equal(detectOperationProtocol('/page#action:removeTeam'), 'next-action')
    assert.equal(detectOperationProtocol('/api#graphql:query:items'), 'graphql')
    assert.equal(detectOperationProtocol('/page#section'), 'rest')
    assert.equal(
      ledgerTemplatePath({ method: 'GET', pathTemplate: `/api/v1/a/${CUID}` }),
      '/api/v1/a/:id',
    )
    assert.equal(
      ledgerTemplatePath(TEMPLATES[1]!),
      `/environments/:id/settings/teams#next-action:${ACTION_ID}`,
    )
  })

  test('every multiplexed family has open obligations and a non-REST catalog entry with operations', () => {
    const { binding, counters } = seededBinding()
    assert.equal(counters['coverage.seeded.wire_templates'], 3, 'REST templates are not re-seeded')
    const { pending } = binding.port.frontier()
    const open = (family: string) => pending.filter(o => familyOf(o) === family).length
    assert.ok(open(ACTION_FAMILY) > 0, 'CUID-keyed Server Action family is open')
    assert.ok(open('/graphql#graphql') > 0)
    assert.ok(open('/api/trpc/team.delete') > 0)
    assert.ok(
      pending.some(
        o => o.pathTemplate === `/environments/:id/settings/teams#next-action:${ACTION_ID}`,
      ),
    )

    const catalog = buildCompactRouteCatalog(pending)
    const entry = (family: string) => catalog.find(e => e.family === family)
    const action = entry(ACTION_FAMILY)
    assert.equal(action?.protocol, 'next-action')
    assert.deepEqual(action?.operationIds, [`next-action:${ACTION_ID}`, 'action:removeTeam'].sort())
    assert.equal(entry('/graphql#graphql')?.protocol, 'graphql')
    assert.ok((entry('/graphql#graphql')?.operationIds?.length ?? 0) > 0)
    assert.equal(entry('/api/trpc/team.delete')?.protocol, 'trpc')

    // Engines fold the wire rows first: the id-normalized ledger rows of those same operations are not re-emitted.
    const reEmitted = coverageFrontierTemplates(binding.port, TEMPLATES).map(t => t.pathTemplate)
    assert.ok(reEmitted.length > 0, 'route-IR rows are still emitted')
    assert.ok(reEmitted.every(p => !p.includes('#next-action:') && !p.startsWith('/graphql')))
    assert.ok(!reEmitted.includes('/api/trpc/team.delete'))
    assert.ok(
      coverageFrontierTemplates(binding.port, []).some(t => t.pathTemplate.startsWith('/graphql#')),
    )
  })

  test('an unreadable projection snapshot fails closed', () => {
    const { binding, dir } = seededBinding()
    assert.throws(
      () => binding.seedFromProjection({ dir, routeIr: null, sourceModules: null }, null),
      /snapshot is unreadable/,
    )
  })

  test('a 5-lane claim wave spreads across REST and multiplexed protocols even when REST is ranked first', () => {
    for (const ranked of [false, true]) {
      const { binding } = seededBinding()
      if (ranked) binding.port.setFamilyPriorityRanks(new Map(REST_PATHS.map((p, i) => [p, i])))
      const claimed = ['w0', 'w1', 'w2', 'w3', 'w4'].map(id => {
        const item = binding.port.claimNextObligation(id)
        assert.ok(item?.kind === 'obligation', 'a claimable obligation')
        return item.obligation
      })
      const protocols = new Set(claimed.map(protocolOf))
      assert.ok(protocols.has('rest'), `ranked=${ranked}: REST is claimed`)
      assert.ok(protocols.size > 1, `ranked=${ranked}: not 5/5 one protocol (${[...protocols]})`)
      if (ranked)
        assert.equal(familyOf(claimed[0]!), REST_PATHS[0], 'model rank still leads the wave')
    }
  })
})

describe('selectDiverseNextObligation protocol spread', () => {
  const row = (path: string): PrioritizedObligation => ({
    key: `POST ${path}`,
    method: 'POST',
    pathTemplate: path,
    tier: 0,
    attempts: 0,
  })
  const rows = [
    ...REST_PATHS.map(row),
    row(`/environments/:id/settings/teams#next-action:${ACTION_ID}`),
    row('/graphql#gql:mutation:deleteItem'),
  ]
  const ranks = new Map(REST_PATHS.map((p, i) => [p, i]))

  test('unheld protocols are served before a held protocol, then the model rank resumes', () => {
    const leases: PrioritizedObligation[] = []
    for (let i = 0; i < 4; i++) {
      const next = selectDiverseNextObligation(
        rows.filter(r => !leases.includes(r)),
        rows,
        leases,
        ranks,
      )
      assert.ok(next)
      leases.push(next)
    }
    assert.deepEqual(
      leases.map(protocolOf),
      ['rest', 'next-action', 'graphql', 'rest'],
      'one lane per protocol, then the ranked REST families',
    )
    assert.equal(leases[0]!.pathTemplate, REST_PATHS[0])
    assert.equal(leases[3]!.pathTemplate, REST_PATHS[1])
  })
})
