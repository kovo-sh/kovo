/**
 * @kernel
 * QA-36471066E n3: the `quantity_conservation` serial control calibrates the probe only when every control mutation is
 * the same operation as a cited probe action. The key was method + route + actor only, so a control restock of one unit
 * calibrated a probe restock of a hundred units (or of another query / concrete object), lowering the ceiling into a
 * false `conservation_violated`. The key now binds the request body readings, the canonical non-auth query and the
 * concrete path; a mismatch withholds `controlDelta` (fail closed). Clean twin: an identical request still calibrates.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-0123456789abcdef'
const T0 = 1_796_000_000_000
const INV = '/api/inventory/sku_a'
const actor = { handle: 'member_a', role: 'member', tenant: 'tenant-a' }

type Req = { pq: string; body?: string }
const entry = (
  id: string,
  arm: 'control' | 'probe',
  method: string,
  req: Req,
  json: unknown,
  sent: number,
) =>
  ({
    exchangeId: id,
    timestampMs: T0 + sent,
    startedAt: T0 + sent,
    endedAt: T0 + sent + 20,
    actorPersona: 'member_a',
    hostSignature: SIG,
    step: {
      id,
      arm,
      method,
      pathAndQuery: req.pq,
      route: req.pq.split('?')[0],
      status: 200,
      json,
      actor,
      ...(req.body === undefined ? {} : { requestBody: req.body }),
    },
  }) as unknown as HydratableEntry

function controlDelta(control: Req, probe: Req): unknown {
  const es = [
    entry('c-base', 'control', 'GET', { pq: INV }, { qty: 7 }, 100),
    entry('c-restock', 'control', 'POST', control, { ok: true }, 200),
    entry('c-fin', 'control', 'GET', { pq: INV }, { qty: 8 }, 300),
    entry('v-base', 'probe', 'GET', { pq: INV }, { qty: 8 }, 400),
    entry('v-restock', 'probe', 'POST', probe, { ok: true }, 500),
    entry('v-fin', 'probe', 'GET', { pq: INV }, { qty: 108 }, 600),
  ]
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'quantity_conservation',
      quantitySelector: '$.qty',
      baselineReadback: 'v-base',
      finalReadback: 'v-fin',
      actions: ['v-restock'],
      controlBaselineReadback: 'c-base',
      controlFinalReadback: 'c-fin',
    },
    { entriesById: new Map(es.map(x => [x.exchangeId, x])) } as never,
    SIG,
  ).controlDelta
}

const body = (units: number) => JSON.stringify({ sku: 'sku_a', units })

describe('quantity_conservation serial control binds the whole operation (QA-36471066E n3)', () => {
  it('clean twin: an identical control request calibrates the control delta', () => {
    const req = { pq: '/api/restock?warehouse=w1', body: body(1) }
    assert.equal(controlDelta(req, req), 1)
  })

  it('a control with a different request body never calibrates the probe', () => {
    assert.equal(
      controlDelta({ pq: '/api/restock', body: body(1) }, { pq: '/api/restock', body: body(100) }),
      undefined,
    )
  })

  it('a control with a different query never calibrates the probe', () => {
    const b = body(1)
    assert.equal(
      controlDelta(
        { pq: '/api/restock?scale=1', body: b },
        { pq: '/api/restock?scale=100', body: b },
      ),
      undefined,
    )
  })

  it('a control on a different concrete object behind one route template never calibrates the probe', () => {
    const b = body(1)
    const ctl = entry('x', 'control', 'POST', { pq: '/api/items/a/restock', body: b }, {}, 0)
    assert.ok(ctl)
    assert.equal(
      controlDelta(
        { pq: '/api/items/a/restock', body: b },
        { pq: '/api/items/b/restock', body: b },
      ),
      undefined,
    )
  })
})
