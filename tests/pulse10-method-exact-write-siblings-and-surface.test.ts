/**
 * PULSE10-P0 Stream 1 (Rung 1, hermetic, `$0`, < 5s): method-exact write-sibling tracking and the signal-dense
 * `wait_for_workers` surface, over the REAL `SwarmRouteLedger` and `RootOrchestrator`.
 *
 *   (a) a settled `GET /api/items/:id` prove never retires `DELETE` / `PATCH /api/items/:id` from
 *       `unprobedRouteFamilies`, the diversity order or `unprobedWriteRoutes`;
 *   (b) a live-`2xx` `GET /api/items/:id` names BOTH discovered unsent `DELETE` and `PATCH` even after `POST /api/items`
 *       was sent; a read-only `GET /api/about` with no discovered write method has no `no_write_sibling` row;
 *   (c) the idle surface carries `unprovedLive2xxOps`, joins a read thrash row with its unsent write siblings, orders
 *       those siblings first, keeps the flat 300-GET `unprobedRoutes` list in the spill only, and a busy Root still
 *       sees the live write-sibling gaps.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import {
  orderObligationsByDiversity,
  type PrioritizedObligation,
} from '../src/server/core/coverage/obligation-priority.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { unprobedWriteRoutesOf } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootIdleSurfaceFacts,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import type { ThrashRoute } from '../src/server/engine/coding-swarm/root-route-probe-coverage.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'

const NOW = 1_000_000
const planes: string[] = []
after(() => {
  for (const p of planes) rmSync(p, { recursive: true, force: true })
})

const route = (method: string, pathTemplate: string) => ({ method, pathTemplate })

let seq = 0
const ex = (
  persona: string,
  method: string,
  path: string,
  status: number,
): ExploreScriptExchange => ({
  exchangeId: `e${(seq += 1)}`,
  persona,
  method,
  path,
  status,
  bytes: 2,
  preview: '{}',
  bodyDigest: `sha256:${seq}`,
  foreignCanaryHits: [],
})

function ledgerOf() {
  const ledger = new SwarmRouteLedger({
    target: 'http://app-a.test',
    counter: () => {},
    personas: [
      { id: 'alice', authenticated: true, tenant: 't1', role: 'member' },
      { id: 'bob', authenticated: true, tenant: 't2', role: 'member' },
    ],
    onAnomaly: () => {},
  })
  const plane = mkdtempSync(join(tmpdir(), 'kovo-pulse10-plane-'))
  planes.push(plane)
  const fold = (exchanges: ExploreScriptExchange[]): void =>
    void ledger.foldExplore({ workerId: 'w1', roundId: 'r1', exchanges, personaCount: 2, plane })
  return { ledger, fold }
}

const settleRejected = (ledger: SwarmRouteLedger, opId: string): void =>
  ledger.settleProve(
    proveDispositionOf(
      { oracle: 'cross_tenant_read', opId },
      { confirmed: false, reasonCode: 'enforced_control' },
    ),
  )

describe('(a) a read prove never retires the state-changing methods on the same resource', () => {
  test('unprobedRouteFamilies keeps /api/items until every sent method is settled', () => {
    const { ledger, fold } = ledgerOf()
    fold([
      ex('alice', 'GET', '/api/items/1', 200),
      ex('alice', 'DELETE', '/api/items/1', 403),
      ex('alice', 'PATCH', '/api/items/1', 403),
    ])
    settleRejected(ledger, 'GET /api/items/1')
    assert.deepEqual(ledger.unprobedRouteFamilies(), ['/api/items'])
    settleRejected(ledger, 'DELETE /api/items/1')
    assert.deepEqual(
      ledger.unprobedRouteFamilies(),
      ['/api/items'],
      'one refused actor settles no write',
    )
    const settle = (method: string) =>
      ledger.settleProve(
        proveDispositionOf(
          { oracle: 'cross_tenant_read', opId: `${method} /api/items/1` },
          { confirmed: false, reasonCode: 'not_applicable' },
        ),
      )
    settle('DELETE')
    settle('GET')
    assert.deepEqual(ledger.unprobedRouteFamilies(), ['/api/items'], 'DELETE never settles PATCH')
    settle('PATCH')
    assert.deepEqual(ledger.unprobedRouteFamilies(), [])
  })

  test('diversity order: GET attempts on a family never sort its unsent DELETE behind other families', () => {
    const row = (key: string, method: string, pathTemplate: string, attempts: number) =>
      ({ key, method, pathTemplate, tier: 0, attempts }) satisfies PrioritizedObligation
    const ordered = orderObligationsByDiversity([
      row('items-read', 'GET', '/api/items/[id]', 6),
      row('items-delete', 'DELETE', '/api/items/[id]', 0),
      row('other-read', 'GET', '/api/other/[id]', 0),
    ]).map(r => r.key)
    assert.equal(ordered[0], 'items-delete')
  })

  test('unprobedWriteRoutes keeps DELETE and PATCH after the GET item prove', () => {
    const { ledger, fold } = ledgerOf()
    ledger.seedDeclaredRoutes([
      route('DELETE', '/api/items/{itemId}'),
      route('PATCH', '/api/items/{itemId}'),
    ])
    fold([ex('alice', 'GET', '/api/items/1', 200)])
    settleRejected(ledger, 'GET /api/items/1')
    const writes = unprobedWriteRoutesOf({
      ...ledger.coverage(),
      untouchedDirs: [],
      thrashRoutes: [],
    })
    assert.deepEqual(writes, ['DELETE /api/items/{itemId}', 'PATCH /api/items/{itemId}'])
  })
})

describe('(b) per-method live-2xx write siblings', () => {
  test('a sent POST never silences DELETE / PATCH; a read-only view has no row', () => {
    const { ledger, fold } = ledgerOf()
    ledger.seedDeclaredRoutes([
      route('POST', '/api/items'),
      route('DELETE', '/api/items/{itemId}'),
      route('PATCH', '/api/items/{itemId}'),
      route('GET', '/api/about'),
    ])
    fold([
      ex('alice', 'GET', '/api/items/1', 200),
      ex('alice', 'POST', '/api/items', 201),
      ex('alice', 'GET', '/api/about', 200),
    ])
    const rows = ledger.routeStrataGaps().flatMap(g => (g.kind === 'no_write_sibling' ? [g] : []))
    assert.deepEqual(rows, [
      {
        kind: 'no_write_sibling',
        op: 'GET /api/items/:id',
        liveExemplar: null,
        unsentWriteSiblings: ['DELETE /api/items/{itemId}', 'PATCH /api/items/{itemId}'],
        sentAs: [],
      },
    ])
  })
})

/** A Root over the real ledger; `active` worker slots taken, `thrash` the prove thrash rows. */
function rootOver(ledger: SwarmRouteLedger, o: { active: number; thrash: readonly ThrashRoute[] }) {
  const idle: (RootIdleSurfaceFacts | null)[] = []
  const texts: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => o.active,
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => 0,
    waitForWorkers: async (_waitSec, idleSurface) => {
      const surface = idleSurface()
      idle.push(surface)
      const text = JSON.stringify({ idleSurface: surface })
      texts.push(text)
      return { text, reports: 0, openLeads: 0 }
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
    routeCoverage: () => ({ ...ledger.coverage(), untouchedDirs: [], thrashRoutes: o.thrash }),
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
  const wait = () =>
    root.dispatch({
      id: 'w',
      type: 'function',
      function: { name: 'wait_for_workers', arguments: JSON.stringify({ waitSec: 1 }) },
    })
  return { root, idle, texts, wait }
}

/** A purely alphabetic, distinct segment suffix per index (`aa`, `ba`, ...): never folded into an id shape. */
const letters = (i: number): string =>
  String.fromCharCode(97 + (i % 26)) + String.fromCharCode(97 + Math.floor(i / 26))

describe('(c) the signal-dense wait_for_workers surface', () => {
  const seeded = () => {
    const { ledger, fold } = ledgerOf()
    ledger.seedDeclaredRoutes([
      route('POST', '/api/audit'),
      route('POST', '/api/items'),
      route('DELETE', '/api/items/{itemId}'),
      route('PATCH', '/api/items/{itemId}'),
      ...Array.from({ length: 300 }, (_, i) => route('GET', `/api/section-${letters(i)}`)),
    ])
    fold([
      ex('alice', 'GET', '/api/items/1', 200),
      ex('bob', 'GET', '/api/items/1', 200),
      ex('alice', 'GET', '/api/items', 200),
    ])
    return ledger
  }
  const THRASH: ThrashRoute[] = [
    { op: 'GET /api/items/:id cross_tenant_read', nonConfirming: 9 },
    { op: 'PATCH /api/other/:id cross_tenant_read', nonConfirming: 2 },
  ]

  test('idle: unprovedLive2xxOps, thrash join, risk-first writes, no inline 300-GET dump', async () => {
    const { idle, texts, wait } = rootOver(seeded(), { active: 0, thrash: THRASH })
    await wait()
    const s = idle.at(-1)
    assert.ok(s?.slots === 'idle')
    assert.deepEqual(
      s.unprovedLive2xxOps.map(r => [r.op, r.strata2xx]),
      [['GET /api/items/:id', ['tenant=t1,role=member', 'tenant=t2,role=member']]],
    )
    assert.deepEqual(s.thrashRoutes, [
      {
        ...THRASH[0]!,
        unsentWriteSiblings: ['DELETE /api/items/{itemId}', 'PATCH /api/items/{itemId}'],
      },
      { ...THRASH[1]!, unsentWriteSiblings: [] },
    ])
    assert.deepEqual(s.unprobedWriteRoutes.added, [
      'DELETE /api/items/{itemId}', // (a) live-2xx anchored, thrashed read, parameterized
      'PATCH /api/items/{itemId}',
      'POST /api/items', // (b) live-2xx anchored
      'POST /api/audit', // (c) the rest
    ])
    assert.equal(s.unprobedRouteCount, 304)
    assert.equal('unprobedRoutes' in s, false)
    assert.doesNotMatch(
      texts.at(-1)!,
      /GET \/api\/section-/,
      'the 300 GETs stay in route-coverage.json',
    )
  })

  test('busy: the live write-sibling gaps still surface; nothing to name is null', async () => {
    const busy = rootOver(seeded(), { active: 3, thrash: [] })
    await busy.wait()
    assert.deepEqual(busy.idle.at(-1), {
      slots: 'busy',
      noWriteSiblingOps: [
        {
          op: 'GET /api/items/:id',
          liveExemplar: null,
          unsentWriteSiblings: ['DELETE /api/items/{itemId}', 'PATCH /api/items/{itemId}'],
          sentAs: [],
        },
        {
          op: 'GET /api/items',
          liveExemplar: null,
          unsentWriteSiblings: [
            'POST /api/items',
            'DELETE /api/items/{itemId}',
            'PATCH /api/items/{itemId}',
          ],
          sentAs: [],
        },
      ],
      observedReadOnlyIdRoutes: [],
      repeatedRejectClasses: [],
    })
    const quiet = rootOver(ledgerOf().ledger, { active: 3, thrash: [] })
    await quiet.wait()
    assert.deepEqual(quiet.idle, [null])
  })
})
