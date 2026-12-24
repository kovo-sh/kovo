/**
 * PULSE8-P0 Stream 2 (hermetic, `$0`, < 5s): the warm Root's idle wait facts name the unprobed write routes
 * (live-`2xx` `no_write_sibling` siblings first), seeded from declared-spec routes with no Turn-0 sub-agent phase.
 *
 *   Over the REAL `SwarmRouteLedger`, `wait_for_workers`' `idleSurface` carries `unprobedWriteRoutes` by
 *   `METHOD /template` (the write siblings of a live-`2xx` GET collection first) and `noWriteSiblingOps` joined with
 *   their unsent siblings; the flat `unprobedRoutes` list stays in the spill; the footer counts stay unchanged.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  RootOrchestrator,
  type RootIdleSurfaceFacts,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'

const NOW = 1_800_000_000_000

const route = (method: string, pathTemplate: string) => ({ method, pathTemplate })

/** A Root over the real route ledger: `wait_for_workers` records the idle surface it delivered. */
function rootOver(ledger: SwarmRouteLedger) {
  const idle: (RootIdleSurfaceFacts | null)[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => 0,
    waitForWorkers: async (_waitSec, idleSurface) => {
      const surface = idleSurface()
      idle.push(surface)
      return { text: JSON.stringify({ idleSurface: surface }), reports: 0, openLeads: 0 }
    },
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
    unprobedRouteFamilies: () => ledger.unprobedRouteFamilies(),
    routeCoverage: () => ({ ...ledger.coverage(), untouchedDirs: [], thrashRoutes: [] }),
    spendUsd: () => 0.5,
    elapsedSec: () => 100,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 2, deadlineMs: NOW + 480_000, concurrencyTopology: { explicitOverride: 3 } },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => NOW,
  })
  return { root, idle }
}

describe('idleSurface names the unprobed write routes, live-2xx siblings first', () => {
  test('METHOD /template write rows of a live-2xx no_write_sibling GET lead the list', async () => {
    const ledger = new SwarmRouteLedger({
      target: 'http://app-a.test',
      counter: () => {},
      personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: 'owner' }],
      onAnomaly: () => {},
    })
    ledger.seedDeclaredRoutes([
      route('GET', '/api/zeta'),
      route('POST', '/api/audit'),
      route('PUT', '/api/zeta/{id}'),
      route('PATCH', '/api/records/{recordId}'),
      route('GET', '/api/records/{recordId}/history'),
      route('POST', '/api/items'),
      route('DELETE', '/api/items/:id'),
    ])
    const ex = (path: string, status: number, i: number): ExploreScriptExchange => ({
      exchangeId: `e${i}`,
      persona: 'alice',
      method: 'GET',
      path,
      status,
      bytes: 2,
      preview: '{}',
      bodyDigest: `sha256:${i}`,
      foreignCanaryHits: [],
    })
    const plane = mkdtempSync(join(tmpdir(), 'kovo-pulse8-plane-'))
    after(() => rmSync(plane, { recursive: true, force: true }))
    // Live `2xx` GET collections /api/items and /api/records; /api/zeta answered only 404 (not live).
    ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r1',
      exchanges: [ex('/api/items', 200, 1), ex('/api/records', 200, 2), ex('/api/zeta', 404, 3)],
      personaCount: 1,
      plane,
    })
    const { root, idle } = rootOver(ledger)
    await root.dispatch({
      id: 'w',
      type: 'function',
      function: { name: 'wait_for_workers', arguments: JSON.stringify({ waitSec: 1 }) },
    })
    const surface = idle.at(-1)
    assert.ok(surface?.slots === 'idle')
    assert.deepEqual(surface.noWriteSiblingOps, [
      {
        op: 'GET /api/items',
        liveExemplar: null,
        unsentWriteSiblings: ['POST /api/items', 'DELETE /api/items/:id'],
        sentAs: [],
      },
      {
        op: 'GET /api/records',
        liveExemplar: null,
        unsentWriteSiblings: ['PATCH /api/records/{recordId}'],
        sentAs: [],
      },
    ])
    assert.deepEqual(surface.unprobedWriteRoutes.added, [
      'PATCH /api/records/{recordId}',
      'POST /api/items',
      'DELETE /api/items/:id',
      'POST /api/audit',
      'PUT /api/zeta/{id}',
    ])
    assert.equal(
      surface.unprobedRouteCount,
      7,
      'GET /api/records/{recordId}/history and the 404-only GET /api/zeta stay in the spill',
    )
    assert.equal('unprobedRoutes' in surface, false)
    assert.match(root.hostFacts(), / unprobed_write_routes=5(?: |$)/)
  })
})
