/**
 * What leads the open work (Rung 1, `$0`, < 5s, no internal mocks), over the real surface ledger, tally and Root frontier:
 * writes served to several personas stand ahead of such reads, a marker that crossed personas keeps both its operations near
 * the top once access control is settled, and the Root's push names the open families beside access control. The landings
 * reach the adapter from real explore rounds in `mint-sink-tracer.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type {
  ProofSettlementState,
  SurfaceSighting,
} from '../src/server/core/coverage/surface-ledger-types.ts'
import {
  frontierItemNamed,
  renderFrontierItem,
  wireStateOf,
} from '../src/server/engine/coding-swarm/board-frontier.ts'
import { rootFrontierOf } from '../src/server/engine/coding-swarm/root-surface-facts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { SinkLanding } from '../src/server/verify/coding-prove/prove-markup-trace.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { tappedHop } from './helpers/route-hops.ts'

const ORIGIN = 'https://app-a.test'
const JUDGED = { kind: 'kernel_judged', outcome: 'open' } as const
const UNARMED = { kind: 'host_unarmed', outcome: 'open' } as const
/** A reject code that settles every family it is asked under. */
const REFUTED = 'public_operation_veto'

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: ['ada', 'bob'].map(id => ({ id, authenticated: true })),
  })
  let n = 0
  const answer = (op: string, persona: string, status = 200, forkId?: string): string => {
    const [method = '', path = ''] = op.split(' ')
    const exchangeId = `x${++n}`
    const fork: SurfaceSighting['universe'] =
      forkId === undefined ? { kind: 'canonical' } : { kind: 'fork', forkId }
    const hop = tappedHop({ url: `${ORIGIN}${path}`, method, persona, status, exchangeId })
    adapter.recordHop({ ...hop, fork })
    return exchangeId
  }
  return {
    adapter,
    answer,
    /** A spec bounds the inputs of `op`, so a verdict may close them. */
    bound: (op: string) => declareClosedSchema(ledger, ORIGIN, op),
    judge: (
      op: string,
      oracle: string,
      reasonCode: string,
      verdict: ProofSettlementState = JUDGED,
      personas = ['ada'],
    ) => {
      const [method = '', path = ''] = op.split(' ')
      for (const persona of personas) {
        const by = { oracle, persona, attestedOwners: [], wireObservedServedIdParams: [] }
        const out = ledger.recordProve({
          ...{ origin: ORIGIN, method, path, verdict, reasonCode },
          ...by,
        })
        assert.equal(out.kind, 'recorded')
      }
    },
    land: (...pairs: [write: string, sink: string][]) =>
      adapter.noteSinkLandings(
        pairs.map(([writeExchangeId, sinkExchangeId]): SinkLanding => ({
          ...{ writeOp: '', field: 'name', sinkMethod: 'GET', sinkPage: '', viewer: null },
          ...{ context: { kind: 'text', element: null }, excerpt: '[mint]' },
          ...{ presentBeforeWrite: false, writeExchangeId, sinkExchangeId, universe: 'canonical' },
        })),
      ),
    states: () =>
      adapter
        .frontier()
        .flatMap(i =>
          i.kind === 'operation' ? [`${i.row.method} ${i.row.pathTemplate} ${wireStateOf(i)}`] : [],
        ),
    line: (op: string) => {
      const found = frontierItemNamed(adapter.frontier(), op)
      return found.kind === 'found' ? renderFrontierItem(found.item, 'open') : found.reason
    },
    root: () => rootFrontierOf(adapter.tally()),
  }
}

describe('operations served to several personas', () => {
  it('list every write ahead of every read, one state ahead of several', () => {
    const s = surface()
    const both = (op: string, forks: readonly [string?, string?] = []) => {
      s.answer(op, 'ada', 200, forks[0])
      s.answer(op, 'bob', 200, forks[1])
    }
    both('GET /api/apart', ['f1', 'f2'])
    both('GET /api/health')
    both('GET /api/config')
    both('PATCH /api/apart-write', ['f1', 'f2'])
    both('PUT /api/v4/notifications')
    s.answer('POST /solo', 'ada', 201)
    assert.deepEqual(s.states(), [
      'PUT /api/v4/notifications cross_persona_write_unproved',
      'PATCH /api/apart-write cross_universe_write_unproved',
      'GET /api/health cross_persona_read_unproved',
      'GET /api/config cross_persona_read_unproved',
      'GET /api/apart cross_universe_read_unproved',
      'POST /solo single_persona_write_unproved',
    ])
  })
})

describe('a marker that crossed personas', () => {
  it('keeps its write and its page ahead of routine reads once access control is settled', () => {
    const s = surface()
    s.answer('GET /routine', 'ada')
    const write = s.answer('PATCH /api/me', 'ada')
    const page = s.answer('GET /team/7', 'bob')
    s.judge('PATCH /api/me', 'intra_tenant_rbac', REFUTED)
    s.judge('GET /team/7', 'intra_tenant_rbac', REFUTED, JUDGED, ['bob'])
    s.land([write, page], [write, page])
    assert.deepEqual(s.states(), [
      'PATCH /api/me traced_sink_unproved',
      'GET /team/:id traced_sink_unproved',
      'GET /routine single_persona_read_unproved',
    ])
    const cell =
      '\ttracedSinks=PATCH /api/me(ada)->GET /team/:id(bob)\toutstanding=input_execution,'
    for (const op of ['PATCH /api/me', 'GET /team/:id'])
      assert.ok(s.line(op).includes(cell), s.line(op))
    assert.doesNotMatch(s.line('GET /routine'), /tracedSinks/)
  })

  it('moves nothing when the writer reads it back, an exchange is unknown or the input is settled', () => {
    const s = surface()
    const write = s.answer('PATCH /api/me', 'ada')
    const own = s.answer('GET /me', 'ada')
    s.land([write, own], [write, 'x99'])
    assert.ok(!s.states().join().includes('traced_sink'), s.states().join())
    const page = s.answer('GET /team', 'bob')
    s.land([write, page])
    assert.equal(s.states()[0], 'PATCH /api/me traced_sink_unproved')
    s.bound('PATCH /api/me')
    s.judge('PATCH /api/me', 'xss_stored', REFUTED)
    assert.deepEqual(s.states(), [
      'GET /team traced_sink_unproved',
      'PATCH /api/me single_persona_write_unproved',
      'GET /me single_persona_read_unproved',
    ])
  })
})

describe('unprovedNonAuthzOps on the Root frontier', () => {
  const FAMILIES = '(input_execution,header_contract)'

  it('names a served read whose access claim is settled, and only its open families', () => {
    const s = surface()
    s.answer('GET /search', 'ada')
    s.judge('GET /search', 'intra_tenant_rbac', REFUTED)
    s.answer('GET /refused', 'ada', 403)
    assert.deepEqual(s.root().unprovedServedReads, [])
    assert.deepEqual(s.root().unprovedNonAuthzOps, [`GET /search ${FAMILIES}`])
    s.judge('GET /search', 'header_contract', REFUTED)
    assert.deepEqual(s.root().unprovedNonAuthzOps, ['GET /search (input_execution)'])
    s.bound('GET /search')
    s.judge('GET /search', 'xss_stored', REFUTED)
    assert.deepEqual(s.root().unprovedNonAuthzOps, [])
  })

  it('names a write whose attempt left its input open, and drops it with a verdict', () => {
    const s = surface()
    s.answer('POST /hooks', 'ada', 201)
    s.answer('POST /quiet', 'ada', 201)
    assert.deepEqual(s.root().unprovedNonAuthzOps, [])
    s.judge('POST /hooks', 'xss_stored', 'sandbox_api_misuse', UNARMED)
    assert.deepEqual(s.root().unprovedNonAuthzOps, [`POST /hooks ${FAMILIES}`])
    s.bound('POST /hooks')
    s.judge('POST /hooks', 'xss_stored', REFUTED)
    assert.deepEqual(s.root().unprovedNonAuthzOps, ['POST /hooks (header_contract)'])
  })

  it('keeps a write one silent callback round did not answer for every declared parameter', () => {
    const s = surface()
    s.adapter.seedDeclaredRoutes([
      {
        ...{ method: 'POST', pathTemplate: '/hooks' },
        paramSlots: [{ name: 'url', location: 'body' }],
      },
    ])
    s.judge('POST /hooks', 'ssrf', 'oob_no_connection_hit')
    assert.deepEqual(s.root().unprovedNonAuthzOps, [`POST /hooks ${FAMILIES}`])
  })

  it('names a sent write with an unsent declared parameter or a crossed marker', () => {
    const s = surface()
    const paramSlots = [{ name: 'bio', location: 'body' as const }]
    s.adapter.seedDeclaredRoutes([
      { method: 'PATCH', pathTemplate: '/api/me', paramSlots },
      { method: 'PATCH', pathTemplate: '/never-sent', paramSlots },
    ])
    s.answer('PATCH /api/me', 'ada')
    const write = s.answer('POST /notes', 'ada', 201)
    const page = s.answer('GET /notes', 'bob')
    const names = () => s.root().unprovedNonAuthzOps
    assert.deepEqual(names(), [`PATCH /api/me ${FAMILIES}`, `GET /notes ${FAMILIES}`])
    s.land([write, page])
    assert.deepEqual(names(), [
      `PATCH /api/me ${FAMILIES}`,
      `POST /notes ${FAMILIES}`,
      `GET /notes ${FAMILIES}`,
    ])
  })
})
