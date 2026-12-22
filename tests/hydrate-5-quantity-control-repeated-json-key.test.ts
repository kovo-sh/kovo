/**
 * @kernel
 * qa-caab-d: the `quantity_conservation` serial control reads its quantity from the control baseline / final
 * readbacks. A control readback repeating a JSON key (`"qty":7,"qty":8`) folds last-wins, so it names no single
 * control delta; the oracle already guards the probe readbacks, and the hydrator now withholds `controlDelta`
 * (fail closed, `missing_authorized_delta_or_benign_control`). Clean twin: single-key control reads still calibrate.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-qty-control-repeated-key'
const T0 = 1_796_000_000_000
const INV = '/api/inventory/sku_a'
const RESTOCK = { pq: '/api/restock', body: JSON.stringify({ sku: 'sku_a', units: 1 }) }
const actor = { handle: 'member_a', role: 'member', tenant: 'tenant-a' }

const entry = (
  id: string,
  arm: 'control' | 'probe',
  method: string,
  req: { pq: string; body?: string },
  body: string,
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
      route: req.pq,
      status: 200,
      json: JSON.parse(body) as unknown,
      body,
      actor,
      ...(req.body === undefined ? {} : { requestBody: req.body }),
    },
  }) as unknown as HydratableEntry

function controlDelta(cBase: string, cFin: string): unknown {
  const es = [
    entry('c-base', 'control', 'GET', { pq: INV }, cBase, 100),
    entry('c-restock', 'control', 'POST', RESTOCK, '{"ok":true}', 200),
    entry('c-fin', 'control', 'GET', { pq: INV }, cFin, 300),
    entry('v-base', 'probe', 'GET', { pq: INV }, '{"qty":8}', 400),
    entry('v-restock', 'probe', 'POST', RESTOCK, '{"ok":true}', 500),
    entry('v-fin', 'probe', 'GET', { pq: INV }, '{"qty":108}', 600),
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

describe('quantity_conservation control readbacks with a repeated JSON key (qa-caab-d)', () => {
  it('clean twin: single-key control readbacks calibrate the control delta', () => {
    assert.equal(controlDelta('{"qty":7}', '{"qty":8}'), 1)
  })

  it('a repeated-key control final readback binds no control delta', () => {
    assert.equal(controlDelta('{"qty":7}', '{"qty":108,"qty":8}'), undefined)
  })

  it('a repeated-key control baseline readback binds no control delta', () => {
    assert.equal(controlDelta('{"qty":7,"qty":107}', '{"qty":8}'), undefined)
  })
})
