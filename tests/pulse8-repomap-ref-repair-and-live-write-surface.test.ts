/**
 * PULSE8-P0 Stream 2 (hermetic, `$0`, < 5s): a Turn-0 map with dropped refs gets ONE non-terminal repair turn before
 * wrap-up, and the Root's idle wait facts name the unprobed write routes (live-`2xx` `no_write_sibling` siblings first).
 *
 *   (a) `validateRepoMapArtifact` lists every dropped ref with its reason (`droppedRefs`, `refsDropped` = its length);
 *   (b) a valid map with dropped refs before wrap-up is answered once with the `file:line (reason)` list; the repaired
 *       file publishes with `refsDropped === 0`; past the wrap-up notice, or at a run stop, the valid partial map
 *       publishes as is (no repair turn);
 *   (c) over the REAL `SwarmRouteLedger`, `wait_for_workers`' `idleSurface` carries `unprobedWriteRoutes` by
 *       `METHOD /template` (the write siblings of a live-`2xx` GET collection first) and `noWriteSiblingOps` joined
 *       with their unsent siblings; the flat `unprobedRoutes` list stays in the spill; the footer counts stay unchanged.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { validateRepoMapArtifact } from '../src/server/engine/coding-swarm/repo-map/repo-map-validator.ts'
import {
  REPO_MAP_SCHEMA,
  type RepoMapRoute,
} from '../src/server/engine/coding-swarm/repo-map/repo-map-types.ts'
import {
  RootOrchestrator,
  type RootIdleSurfaceFacts,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmResponse } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { turn0GoodMap } from './helpers/turn0-repo-map-fixtures.ts'
import {
  bashTurn,
  fromList,
  harness,
  lastUser,
  launch,
  removeTurn0TempDirs,
  scriptedLlm,
  textTurn,
  writeMap,
} from './helpers/turn0-repo-map-harness.ts'

after(removeTurn0TempDirs)

const NOW = 1_800_000_000_000

describe('(a) validateRepoMapArtifact lists every dropped ref with its reason', () => {
  test('not_in_repo_files, line_out_of_range and malformed rows', () => {
    const files = new Set(['src/a.ts'])
    const lineCount = (rel: string): number | null => (rel === 'src/a.ts' ? 20 : null)
    const v = validateRepoMapArtifact(
      {
        schema: REPO_MAP_SCHEMA,
        routes: [
          {
            method: 'GET',
            path: '/x',
            handler: { file: 'src/a.ts', line: 2 },
            stateChanging: false,
          },
          {
            method: 'POST',
            path: '/y',
            handler: { file: 'src/b.ts', line: 3 },
            stateChanging: true,
          },
          {
            method: 'PUT',
            path: '/z',
            handler: { file: 'src/a.ts', line: 99 },
            stateChanging: true,
          },
          { method: 'PATCH', path: '/w' },
        ],
        authFiles: [{ at: { file: '/etc/passwd', line: 1 } }],
        highValue: [],
      },
      files,
      lineCount,
    )
    assert.equal(v?.kind, 'valid')
    assert.equal(v?.artifact.routes.length, 1)
    assert.deepEqual(v?.droppedRefs, [
      { reason: 'not_in_repo_files', file: 'src/b.ts', line: 3 },
      { reason: 'line_out_of_range', file: 'src/a.ts', line: 99, lineCount: 20 },
      { reason: 'malformed' },
      { reason: 'not_in_repo_files', file: '/etc/passwd', line: 1 },
    ])
    assert.equal(v?.refsDropped, 4)
  })
})

/** A good java-spring map plus one route whose handler line is past its file's end. */
function mapWithDroppedRef(): { readonly doc: Record<string, unknown[]>; readonly bad: string } {
  const doc = turn0GoodMap('java-spring', 'java-spring/') as Record<string, unknown[]>
  const first = doc.routes![0] as { handler: { file: string } }
  doc.routes!.push({
    method: 'DELETE',
    path: '/api/extra/{id}',
    handler: { file: first.handler.file, line: 9999 },
    guards: [],
    principalScope: 'tenant',
    stateChanging: true,
  })
  return { doc, bad: `${first.handler.file}:9999` }
}

describe('(b) the Turn-0 recon repairs dropped refs once before wrap-up', () => {
  test('one repair notice lists file:line (reason); the repaired map publishes with refsDropped=0', async () => {
    const h = harness()
    const { doc, bad } = mapWithDroppedRef()
    const good = turn0GoodMap('java-spring', 'java-spring/')
    const o = await launch(
      h,
      scriptedLlm(
        h,
        fromList([
          bashTurn(writeMap(doc)),
          textTurn('done'),
          bashTurn(writeMap(good)),
          textTurn('fixed'),
        ]),
      ),
    )
    assert.equal(o.kind, 'published', JSON.stringify(o))
    if (o.kind !== 'published') return
    const notice = lastUser(h.requests[2]!)
    assert.match(
      notice,
      /^\[host notice\] \/kovo-scratch\/repo-map\.json is valid, but 1 ref\(s\) were dropped/,
    )
    assert.ok(notice.includes(`${bad} (line_out_of_range, the file has `), notice)
    assert.equal(h.counts.get('repo_map.ref_repair_retry'), 1)
    assert.equal(o.refsDropped, 0)
    assert.equal(o.turns, 4)
    assert.equal(h.counts.has('repo_map.ref_dropped'), false)
    assert.equal(JSON.parse(readFileSync(join(h.plane, 'repo-map.json'), 'utf8')).routes.length, 2)
  })

  test('the repair notice is non-terminal and sent once: an unrepaired reply publishes the partial map', async () => {
    const h = harness()
    const { doc } = mapWithDroppedRef()
    const turns = [bashTurn(writeMap(doc)), textTurn('done'), textTurn('still done')]
    const o = await launch(h, scriptedLlm(h, fromList(turns)))
    assert.equal(o.kind, 'published', JSON.stringify(o))
    assert.equal(o.kind === 'published' ? o.refsDropped : null, 1)
    assert.equal(h.counts.get('repo_map.ref_repair_retry'), 1)
    assert.equal(h.counts.get('repo_map.ref_dropped'), 1)
  })

  test('past the wrap-up notice the valid partial map publishes at once (no repair turn)', async () => {
    const h = harness()
    const { doc } = mapWithDroppedRef()
    // 120s of run wall => an 18s recon wall; 15s of clock skew puts the wrap-up notice due before the first turn.
    const now = () => Date.now() - 15_000
    const o = await launch(
      h,
      scriptedLlm(h, fromList([bashTurn(writeMap(doc)), textTurn('done')])),
      {
        now,
        deadlineMs: now() + 120_000,
      },
    )
    assert.equal(o.kind, 'published', JSON.stringify(o))
    assert.equal(o.kind === 'published' ? o.refsDropped : null, 1)
    assert.equal(h.counts.has('repo_map.ref_repair_retry'), false)
  })

  test('a run stop during the repair turn still publishes the valid partial map', async () => {
    const h = harness()
    const { doc } = mapWithDroppedRef()
    const stop = new AbortController()
    const turns: SwarmLlmResponse[] = [bashTurn(writeMap(doc)), textTurn('done')]
    const llm = scriptedLlm(h, turn => {
      if (turn === 2) {
        stop.abort()
        throw new DOMException('stopped', 'AbortError')
      }
      return fromList(turns)(turn)
    })
    const o = await launch(h, llm, { signal: stop.signal })
    assert.equal(h.counts.get('repo_map.ref_repair_retry'), 1)
    assert.equal(o.kind, 'published', JSON.stringify(o))
    assert.equal(o.kind === 'published' ? o.refsDropped : null, 1)
    assert.equal(h.counts.get('repo_map.published_unsettled'), 1)
  })
})

const route = (method: string, path: string): RepoMapRoute => ({
  method,
  path,
  handler: { file: 'src/a.ts', line: 1 },
  guards: [],
  stateChanging: method !== 'GET',
  principalScope: 'tenant',
})

/** A Root over the real route ledger: `wait_for_workers` records the idle surface it delivered. */
function rootOver(ledger: SwarmRouteLedger) {
  const idle: (RootIdleSurfaceFacts | null)[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    activeWorkerFacts: () => [],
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
      split: { notApplicable: 0, gap: 0, transient: 0 },
      lastByWorker: new Map(),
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
    now: () => NOW,
  })
  return { root, idle }
}

describe('(c) idleSurface names the unprobed write routes, live-2xx siblings first', () => {
  test('METHOD /template write rows of a live-2xx no_write_sibling GET lead the list', async () => {
    const ledger = new SwarmRouteLedger({
      target: 'http://app-a.test',
      counter: () => {},
      personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: 'owner' }],
      onAnomaly: () => {},
    })
    ledger.seedRepoMapRoutes([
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
      { op: 'GET /api/items', unsentWriteSiblings: ['POST /api/items', 'DELETE /api/items/:id'] },
      { op: 'GET /api/records', unsentWriteSiblings: ['PATCH /api/records/{recordId}'] },
    ])
    assert.deepEqual(surface.unprobedWriteRoutes, [
      'PATCH /api/records/{recordId}',
      'POST /api/items',
      'DELETE /api/items/:id',
      'POST /api/audit',
      'PUT /api/zeta/{id}',
    ])
    assert.equal(
      surface.unprobedRouteCount,
      6,
      'GET /api/records/{recordId}/history stays in the spill',
    )
    assert.equal('unprobedRoutes' in surface, false)
    assert.match(root.hostFacts(), / unprobed_write_routes=5(?: |$)/)
  })
})
