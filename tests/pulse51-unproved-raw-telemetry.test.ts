/**
 * The Root's `unproved_*` footer segments name the open routes and personas, not only their counts (< 5s, `$0`), over
 * the real surface ledger, adapter and footer renderer.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooterDelta,
  rootFooterSegments,
  type RootFooterFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const A = 'http://app-a.test'
const B = 'http://app-b.test'

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: ['alice', 'bob', 'carol'].map(id => ({ id, authenticated: true })),
    onAnomaly: () => {},
  })
  let n = 0
  const answer = (method: string, path: string, persona: string, status: number, origin = A) => {
    const by = {
      exchangeId: `ex-${++n}`,
      persona,
      authenticated: true,
      status,
      locationTemplate: null,
      wireObservedServedIdParams: [],
      attestedOwners: [],
    }
    const universe = { kind: 'canonical' } as const
    const round = { universe, workerId: 'w1', roundId: `r${n}`, liveExemplar: null }
    assert.equal(ledger.recordExchange({ origin, method, path, ...by, ...round }).kind, 'recorded')
  }
  const segments = () => rootFooterSegments(factsOf(adapter))
  const unproved = () =>
    segments()
      .filter(s => s.key.startsWith('unproved_'))
      .map(s => s.text)
  return { adapter, answer, segments, unproved }
}

const factsOf = (adapter: RunSurfaceAdapter): RootFooterFacts => ({
  money: moneyLeft(10, 0),
  spendUsd: 0,
  secondsLeft: null,
  activeChildren: 0,
  openLeads: { authz: 0, nonAuthz: 0, untagged: 0 },
  servedLeads: [],
  maxChildren: 0,
  labCopy: { kind: 'idle' },
  idleSlots: 0,
  uncollectedReports: 0,
  provesRun: { authz: 0, nonAuthz: 0 },
  confirmed: { authz: 0, nonAuthz: 0 },
  transportErrorUnresolved: 0,
  rejectSplit: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
  forbidden: { forbidden: 0, sends: 0 },
  personaExchanges: [],
  authenticatedSends: [],
  surfaceCollapse: '',
  boardLeads: 0,
  refusedWrites: 0,
  anchoredDirs: { anchored: 0, total: 0, unvisited: [] },
  surface: adapter.tally(),
  routeCoverageFile: null,
})

describe('unproved_* footer segments', () => {
  it('are all elided while nothing is unproved', () => {
    const { adapter, unproved } = surface()
    adapter.seedDeclaredRoutes([{ method: 'GET', pathTemplate: '/spec-only' }])
    assert.deepEqual(unproved(), [])
  })

  it('carry the counts and the collection-403 DELETEs; the coverage rows name every operation and persona', () => {
    const { adapter, answer, unproved } = surface()
    adapter.declareSource([{ method: 'DELETE', pathTemplate: '/keys/{id}' }])
    for (const persona of ['alice', 'bob']) {
      answer('GET', '/orders/7', persona, 200)
      answer('PATCH', '/orders/7', persona, 204)
    }
    for (const persona of ['bob', 'carol']) answer('GET', '/keys', persona, 403)
    assert.deepEqual(unproved(), [
      'unproved_source_routes=1',
      'unproved_cross_persona_2xx=2 (reads=1 writes=1)',
      'unproved_delete_beside_collection_403=1 [DELETE /keys/:id]',
    ])
    const coverage = adapter.coverage()
    const both = {
      origin: A,
      wireObservedServedIdParams: [],
      personas: ['alice', 'bob'],
      refusedElsewhere: ['bob'],
    }
    assert.deepEqual(coverage.unproved_source_routes, [
      { op: 'DELETE /keys/:id', origin: A, wireObservedServedIdParams: [] },
    ])
    assert.deepEqual(coverage.unproved_cross_persona_2xx, [
      { op: 'GET /orders/:id', access: 'read', ...both },
      { op: 'PATCH /orders/:id', access: 'write', ...both },
    ])
    assert.deepEqual(coverage.unproved_delete_beside_collection_403, [
      {
        op: 'DELETE /keys/:id',
        origin: A,
        wireObservedServedIdParams: [],
        collection: '/keys',
        refusedPersonas: ['bob', 'carol'],
      },
    ])
  })

  it('tell the same operation on two origins apart', () => {
    const { adapter, answer, unproved } = surface()
    for (const persona of ['alice', 'bob']) {
      answer('GET', '/orders', persona, 200)
      answer('GET', '/orders', persona, 200, B)
    }
    assert.deepEqual(unproved(), ['unproved_cross_persona_2xx=2 (reads=2 writes=0)'])
    assert.deepEqual(
      adapter.coverage().unproved_cross_persona_2xx.map(r => [r.origin, r.op, r.personas]),
      [A, B].map(origin => [origin, 'GET /orders', ['alice', 'bob']]),
    )
  })

  it('count every entry, and the coverage rows name each in full, however many', () => {
    const { adapter, unproved } = surface()
    const paths = Array.from({ length: 300 }, (_, i) => `/area-${'x'.repeat(i % 7)}/route${i}x`)
    adapter.declareSource(paths.map(pathTemplate => ({ method: 'GET', pathTemplate })))
    const ops = adapter.coverage().unproved_source_routes.map(r => r.op)
    assert.equal(ops.length, 300)
    assert.deepEqual(unproved(), ['unproved_source_routes=300'])
  })

  it('a newly opened route rides the next delta beside the counts still open', () => {
    const { adapter, answer, segments, unproved } = surface()
    for (const persona of ['alice', 'bob']) answer('GET', '/orders', persona, 200)
    const first = renderRootFooterDelta(segments(), FRESH_ROOT_FOOTER)
    adapter.declareSource([{ method: 'POST', pathTemplate: '/orders' }])
    const second = renderRootFooterDelta(segments(), first.state)
    assert.deepEqual(unproved(), [
      'unproved_source_routes=1',
      'unproved_cross_persona_2xx=1 (reads=1 writes=0)',
    ])
    assert.ok(second.text.includes(' unproved_source_routes=1'), second.text)
    assert.ok(second.text.includes(' unproved_cross_persona_2xx=1 '), second.text)
    assert.ok(!second.text.includes('declared_spec_ops'), 'an unchanged count that is no open work')
  })
})
