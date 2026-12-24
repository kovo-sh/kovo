/**
 * PULSE7-P0 Stream 1 (hermetic, `$0`, < 5s): the warm Root footer names the unprobed write routes verbatim, with zero
 * Turn-0 sub-agent (`repo_map`) segment.
 *
 *   (a) a Root over the REAL `SwarmRouteLedger` never renders a `repo_map=` segment (no Turn-0 recon phase);
 *   (b) declared-spec routes seeded into the REAL `SwarmRouteLedger` surface as `unprobed_routes=<N>` beside
 *       `unprobed_write_routes=<M>` (the non-GET/HEAD/OPTIONS rows of `probeCoverage().unprobedRoutes`);
 *   (c) the Root legend and the `finish_scan` disposition description name every route-coverage key (no new hold).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { FINISH_SCAN_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { renderRootProgressLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'

const NOW = 1_800_000_000_000
const route = (method: string, pathTemplate: string) => ({ method, pathTemplate })

/** A Root over the real route ledger (its `probeCoverage` feeds `routeCoverage`), every other fact zero. */
function rootOver(ledger: SwarmRouteLedger | null): RootOrchestrator {
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => 0,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => ({
      ...(ledger?.coverage() ?? {
        redirected_writes: [],
        unprovedLive2xxOps: [],
        routeStrataGaps: [],
        unprobedRoutes: [],
        notFoundOnlyRoutes: [],
        observedLivePrefixes: [],
        unprefixedNotFoundOnly: [],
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
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => NOW,
  })
}

describe('(a) the warm Root footer has no Turn-0 repo_map segment', () => {
  test('neither an empty nor a seeded ledger renders repo_map=', () => {
    assert.doesNotMatch(rootOver(null).hostFacts(), /repo_map=/)
    const ledger = new SwarmRouteLedger({
      target: 'http://app-a.test',
      counter: () => {},
      personas: [],
      onAnomaly: () => {},
    })
    ledger.seedDeclaredRoutes([route('POST', '/api/items')])
    assert.doesNotMatch(rootOver(ledger).hostFacts(), /repo_map=/)
  })
})

describe('(b) unprobed_write_routes from the real route ledger', () => {
  test('declared-spec routes nobody probed surface as unprobed_routes=N unprobed_write_routes=M', () => {
    const ledger = new SwarmRouteLedger({
      target: 'http://app-a.test',
      counter: () => {},
      personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: 'owner' }],
      onAnomaly: () => {},
    })
    ledger.seedDeclaredRoutes([
      route('GET', '/api/items'),
      route('HEAD', '/api/items'),
      route('POST', '/api/items'),
      route('DELETE', '/api/items/{id}'),
      route('patch', '/api/items/{id}'),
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
    ledger.seedDeclaredRoutes([route('GET', '/api/items'), route('OPTIONS', '/api/items')])
    const facts = rootOver(ledger).hostFacts()
    assert.match(facts, / unprobed_routes=2(?: |$)/)
    assert.doesNotMatch(facts, /unprobed_write_routes=/)
  })
})

describe('(c) legend and finish_scan name the route-coverage keys', () => {
  test('legend rows and finish_scan disposition description', () => {
    const legend = renderRootProgressLegend()
    assert.doesNotMatch(legend, /repo_map/)
    assert.match(legend, /unprobed_routes: declared-spec\/wire\/served-spec METHOD \/template/)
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
