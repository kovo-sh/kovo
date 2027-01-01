/**
 * Two raw facts the Root reads during the run (< 5s, `$0`), over the real surface ledger, adapter and orchestrator.
 *
 *   (a) a lab fork that answered both a source spelling and its mounted twin shows the mount as well as the live target
 *       does; one half on a fork and the other elsewhere, an unattested answer or an unobserved prefix joins nothing;
 *   (b) every `[worker events]` push names the writes the target served with no settled access prove, and holds nothing.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { SightingUniverse } from '../src/server/core/coverage/surface-ledger-types.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { accessOpenOps } from './helpers/open-rows.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { pushedFrontier } from './helpers/worker-events.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const A = 'http://app-a.test'
const LIVE: SightingUniverse = { kind: 'canonical' }
const FORK: SightingUniverse = { kind: 'fork', forkId: 'fork-1', baselineEpoch: { kind: 'unread' } }
const OTHER_FORK: SightingUniverse = {
  kind: 'fork',
  forkId: 'fork-2',
  baselineEpoch: { kind: 'unread' },
}
const UNATTESTED: SightingUniverse = { kind: 'unattested' }

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: [{ id: 'mia', authenticated: true, role: 'member' }],
    onAnomaly: () => {},
  })
  let n = 0
  const answer = (
    op: string,
    status: number,
    universe: SightingUniverse,
    to: string | null = null,
  ): void => {
    const [method = '', path = ''] = op.split(' ')
    const id = `ex-${++n}`
    const out = ledger.recordExchange({
      origin: A,
      method,
      path,
      exchangeId: id,
      persona: 'mia',
      authenticated: true,
      status,
      locationTemplate: to,
      credentialBearing: { kind: 'none' } as const,
      wireObservedServedIdParams: [],
      attestedOwners: [],
      workerId: 'w1',
      roundId: id,
      liveExemplar: null,
      universe,
    })
    assert.equal(out.kind, 'recorded')
  }
  const judge = (method: string, path: string): void => {
    const out = ledger.recordProve({
      attestedOwners: [],
      wireObservedServedIdParams: [],
      origin: A,
      method,
      path,
      oracle: 'intra_tenant_rbac',
      persona: 'mia',
      verdict: { kind: 'kernel_judged', outcome: 'enforced_control' },
      reasonCode: 'public_operation_veto',
    })
    assert.equal(out.kind, 'recorded')
  }
  return { ledger, adapter, answer, judge }
}

const AS_SPELLED = 'DELETE /items/:id'
const MOUNTED = 'DELETE /api/items/:id'

/** How the open-work lists spell the source `DELETE /items/{id}` after `arrange`; both lists must agree. */
function spelledAs(arrange: (s: ReturnType<typeof surface>) => void, mount = '/api'): string[] {
  const s = surface()
  assert.equal(
    s.ledger.recordMount({ kind: 'served_spec', origin: A, path: mount }).kind,
    'recorded',
  )
  s.adapter.declareSource([{ method: 'DELETE', pathTemplate: '/items/{id}' }])
  arrange(s)
  const c = s.adapter.coverage()
  const unsent = c.unsent_mutating_ops.map(r => r.op)
  assert.deepEqual(
    accessOpenOps(c.open_operations).filter(op => op.startsWith('DELETE ')),
    unsent,
  )
  return unsent
}

/** The spelling answered `404` in `spelled`, its mounted twin `200` in `mounted`. */
const pair = (spelled: SightingUniverse, mounted: SightingUniverse) =>
  spelledAs(({ answer }) => {
    answer('GET /items/7', 404, spelled)
    answer('GET /api/items/7', 200, mounted)
  })

describe('(a) a mount pair a lab fork answered', () => {
  it('joins the source spelling to its mounted twin, as a live pair does', () => {
    assert.deepEqual(pair(LIVE, LIVE), [MOUNTED])
    assert.deepEqual(pair(FORK, FORK), [MOUNTED])
  })

  it('joins on a redirect the fork answered and then served', () => {
    const redirected = (served: SightingUniverse): string[] => {
      const { adapter, answer } = surface()
      adapter.declareSource([{ method: 'DELETE', pathTemplate: '/items/{id}' }])
      answer('GET /items/7', 307, FORK, '/en/items/:id')
      answer('GET /en/items/7', 200, served)
      return adapter.coverage().unsent_mutating_ops.map(r => r.op)
    }
    assert.deepEqual(redirected(FORK), [AS_SPELLED.replace('/items', '/en/items')])
    assert.deepEqual(redirected(OTHER_FORK), [AS_SPELLED])
  })

  it('joins nothing when its halves come from two universes, or from one nobody attested', () => {
    assert.deepEqual(pair(LIVE, FORK), [AS_SPELLED])
    assert.deepEqual(pair(FORK, LIVE), [AS_SPELLED])
    assert.deepEqual(pair(FORK, OTHER_FORK), [AS_SPELLED])
    assert.deepEqual(pair(UNATTESTED, UNATTESTED), [AS_SPELLED])
  })

  it('joins nothing on a prefix the app never named, however alike the paths are', () => {
    const guessed = spelledAs(({ answer }) => {
      for (const id of [7, 8, 9]) {
        answer(`GET /items/${id}`, 404, FORK)
        answer(`GET /api/items/${id}`, 200, FORK)
      }
    }, '/v2')
    assert.deepEqual(guessed, [AS_SPELLED])
  })

  it('joins nothing when a fork also serves the spelling', () => {
    const served = spelledAs(({ answer }) => {
      answer('GET /items/7', 404, FORK)
      answer('GET /api/items/7', 200, FORK)
      answer('GET /items/7', 200, OTHER_FORK)
    })
    assert.deepEqual(served, [AS_SPELLED])
  })

  it('joins the one of two mounts a universe answered both halves of, and neither when both fit unsent', () => {
    const twoMounts = (alsoAsked: readonly SightingUniverse[]) =>
      spelledAs(({ ledger, answer }) => {
        ledger.recordMount({ kind: 'served_spec', origin: A, path: '/v2' })
        for (const universe of [LIVE, ...alsoAsked]) answer('GET /items/7', 404, universe)
        answer('GET /api/items/7', 200, LIVE)
        answer('GET /v2/items/7', 200, FORK)
      })
    assert.deepEqual(twoMounts([]), [MOUNTED])
    assert.deepEqual(twoMounts([FORK]), [AS_SPELLED])
  })
})

describe('(b) a worker-events push names the served writes nobody tried to prove', () => {
  function rootOver(adapter: RunSurfaceAdapter) {
    const counters: string[] = []
    const host: RootOrchestrationHost = {
      launch: () => assert.fail('no launch expected'),
      isRunning: () => false,
      stopWorker: () => 'not_running',
      activeChildren: () => 0,
      uncollectedReports: () => 0,
      provesRun: () => ({ authz: 0, nonAuthz: 0 }),
      confirmed: () => ({ authz: 0, nonAuthz: 0 }),
      unresolvedTransportErrorProves: () => 0,
      repeatedRejectClasses: () => [],
      proveRejects: () => ({
        split: {
          policySealed: 0,
          notApplicable: 0,
          noRound: 0,
          hostUnarmed: 0,
          kernelOpen: 0,
          transient: 0,
        },
      }),
      forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
      authenticatedPersonaSends: () => [],
      personaExchanges: () => [],
      ...emptySurfaceHost(),
      surfaceTally: () => adapter.tally(),
      spendUsd: () => 1,
      mainPartMoney: () => moneyLeft(10, 1),
      elapsedSec: () => 60,
      counter: name => void counters.push(name),
    }
    const root = new RootOrchestrator({
      cfg: { budgetUsd: 10, deadlineMs: 600_000, concurrencyTopology: { explicitOverride: 2 } },
      board: new SwarmBoard(() => {}),
      host,
      rootId: 'root',
      hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
      leadPacket: () => null,
      now: () => 0,
    })
    const call = (name: string, args: object) =>
      root.dispatch({
        id: name,
        type: 'function',
        function: { name, arguments: JSON.stringify(args) },
      })
    const named = () => pushedFrontier(root).untriedServedWrites
    return { call, named, counters }
  }

  it('during the run, until each is tried, with no finish_scan and no hold', async () => {
    const { adapter, answer, judge } = surface()
    const { call, named, counters } = rootOver(adapter)
    assert.deepEqual(named(), [])
    answer('PATCH /orders/7', 200, LIVE)
    answer('POST /notes', 201, LIVE)
    answer('GET /orders/7', 200, LIVE)
    answer('DELETE /orders/7', 403, LIVE)
    assert.deepEqual(named(), ['PATCH /orders/:id', 'POST /notes'])
    judge('PATCH', '/orders/7')
    assert.deepEqual(named(), ['POST /notes'])
    assert.deepEqual(counters, [], 'no counter')
    const done = { disposition: 'inconclusive', summary: 'done' }
    assert.deepEqual(await call('finish_scan', done), { kind: 'finished', ...done })
  })
})
