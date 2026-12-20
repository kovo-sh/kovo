/**
 * PULSE7-P0 Stream 1 (hermetic, `$0`, < 5s): an empty Turn-0 repo map never publishes, and the Root footer names the
 * failure and the unprobed write routes verbatim.
 *
 *   (a) `validateRepoMapArtifact` marks `routes: []` (or every route row dropped) `empty_routes`; >= 1 route is `valid`;
 *   (b) a recon that writes a `routes: []` skeleton is told why, granted its final write turn, then ends
 *       `failed: empty_routes` (no `/kovo-shared/repo-map.json`); bound to the Root, `[host progress]` carries
 *       `repo_map=empty_routes`, while a published map adds no `repo_map` segment;
 *   (c) repo-map routes seeded into the REAL `SwarmRouteLedger` surface as `unprobed_routes=<N>` beside
 *       `unprobed_write_routes=<M>` (the non-GET/HEAD/OPTIONS rows of `probeCoverage().unprobedRoutes`);
 *   (d) the Root legend and the `finish_scan` disposition description name every route-coverage key (no new hold).
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { FINISH_SCAN_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { renderRootProgressLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import { validateRepoMapArtifact } from '../src/server/engine/coding-swarm/repo-map/repo-map-validator.ts'
import {
  REPO_MAP_SCHEMA,
  type RepoMapOutcome,
  type RepoMapRoute,
} from '../src/server/engine/coding-swarm/repo-map/repo-map-types.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import {
  bashTurn,
  fromList,
  harness,
  launch,
  lastUser,
  removeTurn0TempDirs,
  scriptedLlm,
  textTurn,
  writeMap,
} from './helpers/turn0-repo-map-harness.ts'

after(removeTurn0TempDirs)

const NOW = 1_800_000_000_000
const files = new Set(['src/a.ts'])
const lineCount = (rel: string): number | null => (rel === 'src/a.ts' ? 20 : null)
const route = (method: string, path: string, line: number): RepoMapRoute => ({
  method,
  path,
  handler: { file: 'src/a.ts', line },
  guards: [],
  stateChanging: method !== 'GET',
  principalScope: 'tenant',
})
const doc = (routes: unknown[]) => ({
  schema: REPO_MAP_SCHEMA,
  routes,
  authFiles: [],
  highValue: [],
})

/** A Root over the real route ledger (its `probeCoverage` feeds `routeCoverage`), every other fact zero. */
function rootOver(ledger: SwarmRouteLedger | null): RootOrchestrator {
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    activeWorkerFacts: () => [],
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, gap: 0, transient: 0 },
      lastByWorker: new Map(),
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => ({
      ...(ledger?.coverage() ?? {
        unprovedLive2xxOps: [],
        routeStrataGaps: [],
        unprobedRoutes: [],
        notFoundOnlyRoutes: [],
      }),
      untouchedDirs: [],
      thrashRoutes: [],
    }),
    spendUsd: () => 1,
    elapsedSec: () => 10,
    counter: () => {},
  }
  return new RootOrchestrator({
    cfg: { budgetUsd: 10, deadlineMs: NOW + 600_000, concurrencyTopology: { explicitOverride: 2 } },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    now: () => NOW,
  })
}

describe('(a) validateRepoMapArtifact: empty_routes', () => {
  test('routes: [] and an all-dropped route list are empty_routes; >= 1 jailed route is valid', () => {
    const empty = validateRepoMapArtifact(doc([]), files, lineCount)
    assert.equal(empty?.kind, 'empty_routes')
    assert.equal(empty?.artifact.routes.length, 0)
    const dropped = validateRepoMapArtifact(doc([route('POST', '/x', 999)]), files, lineCount)
    assert.equal(dropped?.kind, 'empty_routes')
    assert.equal(dropped?.refsDropped, 1)
    const valid = validateRepoMapArtifact(doc([route('POST', '/x', 3)]), files, lineCount)
    assert.equal(valid?.kind, 'valid')
    assert.equal(valid?.artifact.routes.length, 1)
    assert.equal(validateRepoMapArtifact({ schema: 'kovo-repo-map/v2' }, files, lineCount), null)
  })
})

describe('(b) a routes: [] skeleton fails the recon and rides the Root footer', () => {
  test('retry, final write turn, failed: empty_routes, never published; repo_map=empty_routes in [host progress]', async () => {
    const h = harness()
    const o = await launch(
      h,
      scriptedLlm(
        h,
        fromList([
          bashTurn(writeMap(doc([]))),
          textTurn('done'),
          textTurn('done'),
          textTurn('done'),
        ]),
      ),
    )
    assert.equal(o.kind, 'failed', JSON.stringify(o))
    assert.equal(o.kind === 'failed' ? o.reason : null, 'empty_routes')
    assert.match(lastUser(h.requests[2]!), /has 0 valid routes \(refs_dropped=0\)/)
    assert.match(lastUser(h.requests[3]!), /Final write turn/)
    assert.equal(h.counts.get('repo_map.settle_retry.empty_routes'), 1)
    assert.equal(h.counts.get('repo_map.final_write_retry.empty_routes'), 1)
    assert.equal(h.counts.get('repo_map.outcome.failed.empty_routes'), 1)
    assert.equal(h.counts.get('repo_map.outcome.published'), undefined)
    assert.equal(existsSync(join(h.plane, 'repo-map.json')), false)

    const root = rootOver(null)
    assert.doesNotMatch(root.hostFacts(), /repo_map=/, 'unbound: no segment')
    root.bindRepoMap(o)
    assert.match(root.hostFacts(), / repo_map=empty_routes(?: |$)/)
    const published: RepoMapOutcome = {
      kind: 'published',
      artifact: {
        schema: REPO_MAP_SCHEMA,
        authFiles: [],
        highValue: [],
        routes: [route('GET', '/x', 2)],
        tenancy: { model: 'unknown', tenantKey: null, principalFrom: [], roles: [] },
      },
      gaps: { sourceOnly: 0, specOnly: 0, unobserved: 0 },
      turns: 1,
      refsDropped: 0,
    }
    root.bindRepoMap(published)
    assert.doesNotMatch(root.hostFacts(), /repo_map=/)
  })
})

describe('(c) unprobed_write_routes from the real route ledger', () => {
  test('repo-map routes nobody probed surface as unprobed_routes=N unprobed_write_routes=M', () => {
    const ledger = new SwarmRouteLedger({
      target: 'http://app-a.test',
      counter: () => {},
      personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: 'owner' }],
      onAnomaly: () => {},
    })
    ledger.seedRepoMapRoutes([
      route('GET', '/api/items', 2),
      route('HEAD', '/api/items', 3),
      route('POST', '/api/items', 4),
      route('DELETE', '/api/items/{id}', 5),
      route('patch', '/api/items/{id}', 6),
    ])
    const { unprobedRoutes } = ledger.probeCoverage()
    assert.equal(unprobedRoutes.length, 5)
    assert.match(rootOver(ledger).hostFacts(), / unprobed_routes=5 unprobed_write_routes=3(?: |$)/)
  })

  test('only safe-read routes unprobed: unprobed_write_routes is elided (lossless 0)', () => {
    const ledger = new SwarmRouteLedger({
      target: 'http://app-a.test',
      counter: () => {},
      personas: [],
      onAnomaly: () => {},
    })
    ledger.seedRepoMapRoutes([route('GET', '/api/items', 2), route('OPTIONS', '/api/items', 3)])
    const facts = rootOver(ledger).hostFacts()
    assert.match(facts, / unprobed_routes=2(?: |$)/)
    assert.doesNotMatch(facts, /unprobed_write_routes=/)
  })
})

describe('(d) legend and finish_scan name the route-coverage keys', () => {
  test('legend rows and finish_scan disposition description', () => {
    const legend = renderRootProgressLegend()
    assert.match(legend, /repo_map: [^;]*empty_routes/)
    assert.match(legend, /unprobed_routes: repo-map\/wire\/served-spec METHOD \/template/)
    assert.doesNotMatch(legend, /wire-discovered/)
    assert.match(legend, /unprobed_write_routes: unprobed_routes not GET \/ HEAD \/ OPTIONS/)
    const schema = FINISH_SCAN_PI_TOOL.parameters as {
      properties: { disposition: { description: string } }
    }
    const d = schema.properties.disposition.description
    for (const key of [
      'unprobed_routes',
      'unprobed_write_routes',
      'no_write_sibling',
      'route_coverage',
    ])
      assert.ok(d.includes(key), key)
  })
})
