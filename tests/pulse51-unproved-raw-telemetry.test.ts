/**
 * `open_operations` names every open route with who was answered there, and the Root's footer only counts them (< 5s, `$0`),
 * over the real surface ledger, adapter and footer renderer.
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
import { crossPersonaOps, sourceOpenOps } from './helpers/open-rows.ts'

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
      credentialBearing: { kind: 'none' } as const,
      wireObservedServedIdParams: [],
      attestedOwners: [],
    }
    const universe = { kind: 'canonical' } as const
    const round = { universe, workerId: 'w1', roundId: `r${n}`, liveExemplar: null }
    assert.equal(ledger.recordExchange({ origin, method, path, ...by, ...round }).kind, 'recorded')
  }
  const segments = () => rootFooterSegments(factsOf(adapter))
  const openWork = () => segments().find(s => s.key === 'open_work')?.text ?? null
  return { adapter, answer, segments, openWork }
}

const factsOf = (adapter: RunSurfaceAdapter): RootFooterFacts => ({
  money: moneyLeft(10, 0),
  spendUsd: 0,
  secondsLeft: null,
  activeChildren: 0,
  activeAuditors: 0,
  openLeads: { authz: 0, nonAuthz: 0, untagged: 0 },
  servedLeads: [],
  maxChildren: 0,
  labCopy: { kind: 'idle' },
  idleSlots: 0,
  uncollectedReports: 0,
  provesRun: { authz: 0, nonAuthz: 0 },
  confirmed: { authz: 0, nonAuthz: 0 },
  confirmedFootholds: null,
  policySealedFootholds: null,
  transportErrorUnresolved: 0,
  rejectSplit: {
    policySealed: 0,
    notApplicable: 0,
    noRound: 0,
    hostUnarmed: 0,
    kernelOpen: 0,
    transient: 0,
  },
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

describe('open operations', () => {
  it('counts a declared read as unsent until a request reaches it', () => {
    const { adapter, answer, openWork } = surface()
    adapter.seedDeclaredRoutes([{ method: 'GET', pathTemplate: '/spec-only' }])
    assert.equal(openWork(), 'open_work(unsent_source_reads=1)')
    answer('GET', '/spec-only', 'alice', 403)
    assert.equal(openWork(), null)
  })

  it('carry the counts in the footer; the coverage rows name every operation and persona', () => {
    const { adapter, answer, openWork } = surface()
    adapter.declareSource([{ method: 'DELETE', pathTemplate: '/keys/{id}' }])
    for (const persona of ['alice', 'bob']) {
      answer('GET', '/orders/7', persona, 200)
      answer('PATCH', '/orders/7', persona, 204)
    }
    for (const persona of ['bob', 'carol']) answer('GET', '/keys', persona, 403)
    assert.match(
      openWork() ?? '',
      /^open_work\(untried_2xx_writes=1 unsent_mutating_ops=1 unsettled_2xx_writes=1 unproved_2xx_reads=1 /,
    )
    const coverage = adapter.coverage()
    assert.deepEqual(sourceOpenOps(coverage), ['DELETE /keys/:id'])
    assert.deepEqual(
      coverage.open_operations.map(r => [r.method, r.pathTemplate, r.origin, r.answeringPersonas]),
      [
        ['DELETE', '/keys/:id', A, {}],
        ['GET', '/orders/:id', A, { alice: [200], bob: [200] }],
        ['PATCH', '/orders/:id', A, { alice: [204], bob: [204] }],
        ['GET', '/keys', A, { bob: [403], carol: [403] }],
      ],
    )
  })

  it('tell the same operation on two origins apart', () => {
    const { adapter, answer } = surface()
    for (const persona of ['alice', 'bob']) {
      answer('GET', '/orders', persona, 200)
      answer('GET', '/orders', persona, 200, B)
    }
    const { open_operations: open } = adapter.coverage()
    assert.deepEqual(crossPersonaOps(open), ['GET /orders', 'GET /orders'])
    assert.deepEqual(
      open.map(r => [r.origin, Object.keys(r.answeringPersonas)]),
      [A, B].map(origin => [origin, ['alice', 'bob']]),
    )
  })

  it('name each row in full, however many', () => {
    const { adapter } = surface()
    const paths = Array.from({ length: 300 }, (_, i) => `/area-${'x'.repeat(i % 7)}/route${i}x`)
    adapter.declareSource(paths.map(pathTemplate => ({ method: 'GET', pathTemplate })))
    assert.equal(new Set(sourceOpenOps(adapter.coverage())).size, 300)
  })

  it('a newly opened write rides the next delta, and an unchanged count does not', () => {
    const { adapter, answer, segments } = surface()
    for (const persona of ['alice', 'bob']) answer('GET', '/orders', persona, 200)
    const first = renderRootFooterDelta(segments(), FRESH_ROOT_FOOTER)
    adapter.declareSource([{ method: 'POST', pathTemplate: '/orders' }])
    const second = renderRootFooterDelta(segments(), first.state)
    assert.ok(second.text.includes(' unsent_mutating_ops=1 (sibling_2xx=1)'), second.text)
    assert.ok(second.text.includes(' open_work(unsent_mutating_ops=1 '), second.text)
    assert.ok(!second.text.includes('declared_spec_ops'), 'an unchanged count')
  })
})
