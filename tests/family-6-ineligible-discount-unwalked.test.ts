/**
 * @kernel c60-9ec9e66aef (P2): `ineligible_discount` credits the claimed final total only when a view-minted walk of the
 * final readback's raw wire finds it. Before, only a provably `absent` walk vetoed, so an `unwalked` readback (a
 * repeated JSON key whose two readings disagree, a cut body, no recorded body) let a claimed total no wire reading
 * attests confirm. Clean twin: the total on a single-reading final readback still confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  evaluateLegacyEquationConservation,
  type HostSignedRecord,
} from '../src/server/v8-oracle-families.ts'

const T0 = 1_760_000_000_000
const rec = (o: Partial<HostSignedRecord> & { id: string }): HostSignedRecord => ({
  hostSignature: `hmac-sha256:${o.id}:deadbeefcafebabe`,
  timestampMs: T0,
  status: 200,
  method: 'GET',
  route: '/api/orders/42',
  surface: 'http',
  ...o,
})

const discount = (body: string | undefined) =>
  evaluateLegacyEquationConservation({
    equation: 'ineligible_discount',
    baselineReadback: rec({ id: 'base', actorId: 'member_a' }),
    actions: [rec({ id: 'act-1', method: 'POST', timestampMs: T0 + 50 })],
    finalReadback: rec({
      id: 'final',
      actorId: 'member_a',
      timestampMs: T0 + 150,
      ...(body === undefined ? {} : { body }),
    }),
    subtotalAmount: 40,
    requiredThreshold: 100,
    discountApplied: 20,
    baselineDiscount: 0,
    finalTotalPaid: 20,
  })

test('@kernel clean twin: the claimed total on a single-reading final readback confirms', () => {
  assert.equal(discount('{"order":{"subtotal":40,"total":20}}').satisfied, true)
})

test('@kernel FP: a repeated `total` key (first-wins 20, last-wins 40) never credits the claimed total', () => {
  const res = discount('{"order":{"subtotal":40,"total":20,"total":40}}')
  assert.equal(res.satisfied, false)
  assert.equal(res.reason, 'discount_not_reflected_in_final_total')
})

test('@kernel FP: a cut final readback body never credits the claimed total', () => {
  const res = discount('{"order":{"subtotal":40,"total":20')
  assert.equal(res.satisfied, false)
  assert.equal(res.reason, 'discount_not_reflected_in_final_total')
})

test('@kernel FP: a final readback with no recorded body never credits the claimed total', () => {
  const res = discount(undefined)
  assert.equal(res.satisfied, false)
  assert.equal(res.reason, 'discount_not_reflected_in_final_total')
})
