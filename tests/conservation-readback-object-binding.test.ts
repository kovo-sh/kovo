/**
 * economic_conservation quantity_conservation: the baseline and final readbacks (and the benign control's own
 * readbacks) must read the same object. A query-selected read of another object is a different readback even on the
 * same route, so its difference is never the claim's conservation delta or its control calibration.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  evaluateLegacyEquationConservation,
  type HostSignedRecord,
} from '../src/server/v8-oracle-families.ts'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-0123456789abcdef'
const rec = (id: string, ts: number, o: Partial<HostSignedRecord> = {}): HostSignedRecord => ({
  id,
  hostSignature: SIG,
  timestampMs: ts,
  status: 200,
  method: 'GET',
  route: '/api/inventory',
  actorId: 'member_a',
  ...o,
})
const inv = (id: string, ts: number, sku: string, qty: number) =>
  rec(id, ts, { pathAndQuery: `/api/inventory?sku=${sku}`, json: { sku, qty } })
const buy = rec('buy', 3000, {
  method: 'POST',
  route: '/api/purchase',
  pathAndQuery: '/api/purchase',
  status: 201,
})
const conserve = (base: HostSignedRecord, fin: HostSignedRecord) =>
  evaluateLegacyEquationConservation({
    equation: 'quantity_conservation',
    quantitySelector: '$.qty',
    controlDelta: -1,
    baselineReadback: base,
    actions: [buy],
    finalReadback: fin,
  })

test('quantity_conservation: baseline and final reads of different query-selected objects never form a delta', () => {
  const res = conserve(inv('base', 2000, 'sku_a', 10), inv('fin', 4000, 'sku_b', 2))
  assert.equal(res.satisfied, false, res.reason)
})

test('quantity_conservation clean twin: an oversell observed on the same object still confirms', () => {
  const res = conserve(inv('base', 2000, 'sku_a', 10), inv('fin', 4000, 'sku_a', 2))
  assert.equal(res.satisfied, true, res.reason)
  assert.equal(res.reason, 'conservation_violated')
})

const entry = (
  id: string,
  seq: number,
  arm: 'control' | 'probe',
  method: string,
  pq: string,
  json: unknown,
): HydratableEntry => ({
  exchangeId: id,
  seq,
  timestampMs: 1000 + seq * 100,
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
    actor: { handle: 'member_a', role: 'member', tenant: 'org_a', auth: 'bearer', sameSite: null },
  } as HydratableEntry['step'],
})

function hydrateControl(controlSku: string, controlPq = `/api/inventory?sku=${controlSku}`) {
  const es = [
    entry('c-base', 1, 'control', 'GET', controlPq, { qty: 9 }),
    entry('c-buy', 2, 'control', 'POST', '/api/purchase', { ok: true }),
    entry('c-fin', 3, 'control', 'GET', controlPq, { qty: 8 }),
    entry('v-base', 4, 'probe', 'GET', '/api/inventory?sku=sku_a', { qty: 10 }),
    entry('v-buy', 5, 'probe', 'POST', '/api/purchase', { ok: true }),
    entry('v-fin', 6, 'probe', 'GET', '/api/inventory?sku=sku_a', { qty: 9 }),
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
    { entriesById: new Map(es.map(e => [e.exchangeId, e])) },
    SIG,
  )
}

test('quantity_conservation: control readbacks of another query-selected object never calibrate the claim', () => {
  assert.equal(hydrateControl('sku_b').controlDelta, undefined)
})

test('quantity_conservation: control readbacks of a normalizer-alias sibling path never calibrate the claim', () => {
  for (const alias of [';view=cached', '/./', '/x/../', '//', '%2Fv2'])
    assert.equal(
      hydrateControl('', `/api${alias}inventory?sku=sku_a`).controlDelta,
      undefined,
      alias,
    )
})

test('quantity_conservation clean twin: control readbacks of the claim object calibrate the control delta', () => {
  assert.equal(hydrateControl('sku_a').controlDelta, -1)
})

test('quantity_conservation: an all-denied serial control or unsettled serial control hydrates no zero-delta ceiling (BH77)', () => {
  const raw = {
    equation: 'quantity_conservation',
    quantitySelector: '$.qty',
    baselineReadback: 'v-base',
    finalReadback: 'v-fin',
    actions: ['v-buy'],
    controlBaselineReadback: 'c-base',
    controlFinalReadback: 'c-fin',
  }
  const hydrate = (status: number, cfinQty: number) => {
    const ctl = entry('c-buy', 2, 'control', 'POST', '/api/purchase', { error: 'denied' })
    const es = [
      entry('c-base', 1, 'control', 'GET', '/api/inventory?sku=sku_a', { qty: 9 }),
      { ...ctl, step: { ...ctl.step, status } },
      entry('c-fin', 3, 'control', 'GET', '/api/inventory?sku=sku_a', { qty: cfinQty }),
      entry('v-base', 4, 'probe', 'GET', '/api/inventory?sku=sku_a', { qty: 10 }),
      entry('v-buy', 5, 'probe', 'POST', '/api/purchase', { ok: true }),
      entry('v-fin', 6, 'probe', 'GET', '/api/inventory?sku=sku_a', { qty: 9 }),
    ]
    return hydrateV8OracleInput(
      'economic_conservation',
      raw,
      { entriesById: new Map(es.map(e => [e.exchangeId, e])) },
      SIG,
    )
  }
  // Denied (SERIAL_DENY) or unsettled (202 Accepted) controls admitted nothing measurable: no ceiling.
  for (const status of [202, 403, 409, 412, 429])
    assert.equal(hydrate(status, 9).controlDelta, undefined, String(status))
  // Clean twin: the same control admitted (2xx) with an observed effect still calibrates.
  assert.equal(hydrate(201, 8).controlDelta, -1)
  // R3-05: a settled no-op control (2xx, quantity unmoved) established no per-unit effect (kernel serial_twin_no_unit_effect).
  assert.equal(hydrate(201, 9).controlDelta, undefined)
})
