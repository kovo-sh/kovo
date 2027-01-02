/**
 * @kernel
 * QA-5F6F7F95E n6 / n8 (`kernel/support/hydrate-5.ts`):
 *   n6. `quantity_conservation` control calibration binds its four readbacks (control baseline / final, probe
 *       baseline / final) by the one request-identity primitive `ctlRead`, so a read selecting another account by
 *       request header on the same path and actor never calibrates the probe delta.
 *   n8. `selectStateTransitionPair` orders `from` before `to` on host spans (causal host order), never raw send time:
 *       a `from` read still in flight when `to` was sent is no transition.
 * Each has a rejecting FP pin (admitted before the fix) and a clean positive twin.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  hydrateV8OracleInput,
  selectStateTransitionPair,
  type HydratableEntry,
} from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-0123456789abcdef'
const T0 = 1_796_000_000_000
const INV = '/api/inventory?sku=sku_a'
const actor = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org_a',
  auth: 'bearer',
  sameSite: null,
}

const entry = (
  id: string,
  arm: 'control' | 'probe',
  method: string,
  pq: string,
  json: unknown,
  sent: number,
  done: number,
  headers: Record<string, string> = {},
): HydratableEntry =>
  ({
    exchangeId: id,
    timestampMs: T0 + sent,
    startedAt: T0 + sent,
    endedAt: T0 + done,
    actorPersona: 'member_a',
    hostSignature: SIG,
    step: {
      id,
      arm,
      method,
      pathAndQuery: pq,
      route: pq.split('?')[0],
      status: method === 'GET' ? 200 : 201,
      json,
      actor,
      requestHeaders: headers,
    },
  }) as HydratableEntry

const WALLET_A = { 'x-wallet-ref': 'w-a' }
const WALLET_B = { 'x-wallet-ref': 'w-b' }

function controlDelta(h: {
  cBase?: Record<string, string>
  cFin?: Record<string, string>
  vFin?: Record<string, string>
}) {
  const es = [
    entry('c-base', 'control', 'GET', INV, { qty: 9 }, 100, 140, h.cBase ?? WALLET_A),
    entry('c-buy', 'control', 'POST', '/api/purchase', { ok: true }, 200, 240),
    entry('c-fin', 'control', 'GET', INV, { qty: 8 }, 300, 320, h.cFin ?? WALLET_A),
    entry('v-base', 'probe', 'GET', INV, { qty: 10 }, 400, 420, WALLET_A),
    entry('v-buy', 'probe', 'POST', '/api/purchase', { ok: true }, 500, 540),
    entry('v-fin', 'probe', 'GET', INV, { qty: 9 }, 600, 620, h.vFin ?? WALLET_A),
  ]
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'quantity_conservation',
      quantitySelector: '$.qty',
      baselineReadback: 'v-base',
      finalReadback: 'v-fin',
      actions: ['v-buy'],
      controlBaselineReadback: 'c-base',
      controlFinalReadback: 'c-fin',
    },
    { entriesById: new Map(es.map(x => [x.exchangeId, x])) } as never,
    SIG,
  ).controlDelta
}

describe('quantity_conservation readbacks bind by the exact request identity', () => {
  it('clean twin: four readbacks with one selector header calibrate the control delta', () => {
    assert.equal(controlDelta({}), -1)
  })
  it('rejects a control readback selecting another account by request header', () => {
    assert.equal(controlDelta({ cBase: WALLET_B }), undefined)
    assert.equal(controlDelta({ cFin: WALLET_B }), undefined)
  })
  it('rejects a probe final readback selecting another account by request header', () => {
    assert.equal(controlDelta({ vFin: WALLET_B }), undefined)
  })
})

describe('selectStateTransitionPair orders from -> to on host spans', () => {
  const helpers = {
    actorOf: (e: HydratableEntry) => e.actorPersona ?? null,
    probeTenantOf: () => null,
    entryMatchesEntity: () => true,
    anonActorRe: /^anonymous$/,
  }
  const pair = (from: [number, number], to: [number, number]) =>
    selectStateTransitionPair(
      'state:order_1',
      [entry('from', 'probe', 'GET', '/api/orders/1', { s: 'a' }, ...from)],
      [entry('to', 'probe', 'GET', '/api/orders/1', { s: 'b' }, ...to)],
      new Set(),
      helpers,
    )
  it('clean twin: from completed before to was sent', () => {
    assert.equal(pair([100, 140], [200, 240]).ok, true)
  })
  it('rejects a from read still in flight when to was sent (straddle FP)', () => {
    const r = pair([100, 300], [200, 400])
    assert.equal(r.ok, false)
    if (!r.ok) assert.equal(r.reason, 'non_monotonic')
  })
})
