/**
 * What the open work prints beside each operation (Rung 1, `$0`, < 5s, no internal mocks), over the real surface ledger,
 * tally and Root frontier: a marker a later read showed is named on both its operations while their input is open, and
 * the Root's push names the open families beside access control. The landings reach the adapter from real explore rounds in
 * `mint-sink-tracer.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  sightingUniverseOf,
  type ProofSettlementState,
} from '../src/server/core/coverage/surface-ledger-types.ts'
import {
  frontierItemNamed,
  renderFrontierItem,
} from '../src/server/engine/coding-swarm/board-frontier.ts'
import { rootFrontierOf } from '../src/server/engine/coding-swarm/root-surface-facts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { SinkLanding } from '../src/server/verify/coding-prove/prove-markup-trace.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { tappedHop } from './helpers/route-hops.ts'

const ORIGIN = 'https://app-a.test'
const JUDGED = { kind: 'kernel_judged', outcome: 'open' } as const
const CONFIRMED = { kind: 'confirmed', receiptId: 'rc' } as const
const UNARMED = { kind: 'host_unarmed', outcome: 'open' } as const
/** A reject code that settles every family it is asked under but `input_execution`. */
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
    const fork = sightingUniverseOf(forkId === undefined ? null : { forkId, s0Epoch: null })
    const hop = tappedHop({ url: `${ORIGIN}${path}`, method, persona, status, exchangeId })
    adapter.recordHop({ ...hop, fork })
    return exchangeId
  }
  return {
    adapter,
    answer,
    /** A spec declares the inputs of `op`. */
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
    land: (...pairs: [write: string, sink: string, context?: SinkLanding['context']][]) =>
      adapter.noteSinkLandings(
        pairs.map(([writeExchangeId, sinkExchangeId, context]): SinkLanding => ({
          ...{ writeOp: '', field: 'name', sinkMethod: 'GET', sinkPage: '', viewer: null },
          ...{ context: context ?? { kind: 'text', element: null }, excerpt: '[mint]' },
          ...{ presentBeforeWrite: false, writeExchangeId, sinkExchangeId, universe: 'canonical' },
        })),
      ),
    /** The open rows a traced marker names. */
    traced: () =>
      adapter
        .frontier()
        .flatMap(i => (i.kind === 'operation' && i.tracedSinks.length > 0 ? [i.op.route] : [])),
    line: (op: string) => {
      const found = frontierItemNamed(adapter.frontier(), op)
      return found.kind === 'found'
        ? renderFrontierItem(found.item, { kind: 'open' })
        : found.reason
    },
    root: () => rootFrontierOf(adapter.tally()),
  }
}

describe('a marker that crossed personas', () => {
  it('is named on its write and its page once access control is settled, and on no routine read', () => {
    const s = surface()
    s.answer('GET /routine', 'ada')
    const write = s.answer('PATCH /api/me', 'ada')
    const page = s.answer('GET /team/7', 'bob')
    s.judge('PATCH /api/me', 'intra_tenant_rbac', REFUTED)
    s.judge('GET /team/7', 'intra_tenant_rbac', REFUTED, JUDGED, ['bob'])
    s.land([write, page], [write, page])
    assert.deepEqual(s.traced(), ['PATCH /api/me', 'GET /team/:id'])
    const cell =
      '\ttracedSinks=PATCH /api/me(ada)->GET /team/:id(bob)\toutstanding=input_execution,'
    for (const op of ['PATCH /api/me', 'GET /team/:id'])
      assert.ok(s.line(op).includes(cell), s.line(op))
    assert.doesNotMatch(s.line('GET /routine'), /tracedSinks/)
  })

  it('names nothing when an API hands the writer its value back or an exchange is unknown, and a page it opens', () => {
    const s = surface()
    const write = s.answer('PATCH /api/me', 'ada')
    const own = s.answer('GET /me', 'ada')
    s.land([write, own, { kind: 'json_field', path: 'name' }], [write, 'x99'])
    assert.deepEqual(s.traced(), [])
    s.land([write, own])
    assert.deepEqual(s.traced(), ['PATCH /api/me', 'GET /me'])
    const page = s.answer('GET /team', 'bob')
    s.land([write, page])
    assert.deepEqual(s.traced(), ['PATCH /api/me', 'GET /team'])
    s.bound('PATCH /api/me')
    s.judge('PATCH /api/me', 'xss_stored', 'confirmed', CONFIRMED)
    assert.match(
      s.line('PATCH /api/me'),
      /\toutstanding=authz,header_contract/,
      'its input is settled',
    )
  })
})

describe('unprovedNonAuthzOps on the Root frontier', () => {
  const FAMILIES = '(input_execution,header_contract)'
  const READ_FAMILIES = '(input_execution,header_contract,disclosure)'

  it('names a served read whose access claim is settled, and only its open families', () => {
    const s = surface()
    s.answer('GET /search', 'ada')
    s.judge('GET /search', 'intra_tenant_rbac', REFUTED)
    s.answer('GET /refused', 'ada', 403)
    assert.deepEqual(s.root().unprovedServedReads, [])
    assert.deepEqual(s.root().unprovedNonAuthzOps, [`GET /search ${READ_FAMILIES}`])
    s.judge('GET /search', 'header_contract', REFUTED)
    assert.deepEqual(s.root().unprovedNonAuthzOps, ['GET /search (input_execution,disclosure)'])
    s.bound('GET /search')
    s.judge('GET /search', 'xss_stored', REFUTED)
    assert.deepEqual(s.root().unprovedNonAuthzOps, ['GET /search (input_execution,disclosure)'])
    s.judge('GET /search', 'xss_stored', 'confirmed', CONFIRMED)
    assert.deepEqual(s.root().unprovedNonAuthzOps, ['GET /search (disclosure)'])
    s.judge('GET /search', 'sensitive_disclosure', REFUTED)
    assert.deepEqual(s.root().unprovedNonAuthzOps, [])
  })

  it('names served writes before and after attempts, and drops each settled family', () => {
    const s = surface()
    s.answer('POST /hooks', 'ada', 201)
    s.answer('POST /quiet', 'ada', 201)
    const both = [`POST /hooks ${FAMILIES}`, `POST /quiet ${FAMILIES}`]
    assert.deepEqual(s.root().unprovedNonAuthzOps, both)
    s.judge('POST /hooks', 'xss_stored', 'sandbox_api_misuse', UNARMED)
    assert.deepEqual(s.root().unprovedNonAuthzOps, both)
    s.bound('POST /hooks')
    s.judge('POST /hooks', 'xss_stored', 'confirmed', CONFIRMED)
    assert.deepEqual(s.root().unprovedNonAuthzOps, [
      'POST /hooks (header_contract)',
      `POST /quiet ${FAMILIES}`,
    ])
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
    const expected = [
      `PATCH /api/me ${FAMILIES}`,
      `POST /notes ${FAMILIES}`,
      `GET /notes ${READ_FAMILIES}`,
    ]
    assert.deepEqual(names(), expected)
    s.land([write, page])
    assert.deepEqual(names(), expected)
    assert.deepEqual(s.traced(), ['POST /notes', 'GET /notes'])
  })
})
