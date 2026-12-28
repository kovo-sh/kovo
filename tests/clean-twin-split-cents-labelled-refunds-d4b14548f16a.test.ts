// @kernel @fixes kernel-r305-qa-recall-b1efc6-98c6fa2c7942-p0-86159ec65f
/**
 * R3-05 review of d4b14548f16a: refund responses labelled in cents bound the growth of an unlabelled order total, also
 * when no single number repeats (split refunds, a refund before the window, a fee). Labels that explain the growth in
 * major units still confirm.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase } from '../scripts/lib/tp-invariance-replay.mts'

const PIN = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'r305-review-d4b14548f16a-split-cents-labelled-refunds-fp',
)!
type Json = Record<string, unknown>

/** The pinned round with its order totals and refund responses replaced; 100 is paid in major units. */
function confirmed(before: number, after: number, refunds: readonly Json[]): boolean {
  const [base, refund, fin] = [PIN.exchanges[0]!, PIN.exchanges[1]!, PIN.exchanges.at(-1)!]
  const order = (refunded: number): string =>
    JSON.stringify({ id: '1001', total_paid: 100, refunded })
  const actions = refunds.map((r, i) => ({
    ...refund,
    id: `r_a${i + 1}`,
    body: JSON.stringify({ refund_id: `re_${i + 1}`, ...r }),
  }))
  const ids = actions.map(x => x.id),
    composite = PIN.composite!,
    v8 = composite.v8OracleInput!
  return replayCase({
    ...PIN,
    composite: {
      ...composite,
      terminalExchangeId: ids.at(-1)!,
      v8OracleInput: { ...v8, rawInput: { ...v8.rawInput, actions: ids } },
    },
    exchanges: [{ ...base, body: order(before) }, ...actions, { ...fin, body: order(after) }],
  }).confirmed
}

test('FP: the pinned split refund rejects', () => {
  assert.equal(replayCase(PIN).confirmed, false)
})

test('FP: a conserved total in cents rejects when no label repeats it', () => {
  const half = { amount_cents: 2000 }
  assert.equal(confirmed(0, 4000, [half, half]), false, 'split')
  assert.equal(confirmed(0, 4000, [{ amount_cents: '2000' }, half]), false, 'label as text')
  assert.equal(confirmed(1000, 4000, [{ amount_cents: 3000 }]), false, 'refund before the window')
  assert.equal(confirmed(0, 4000, [{ amount_cents: 3900 }]), false, 'fee')
  assert.equal(confirmed(0, 4000, [{ amount: 40, amount_cents: 4000 }]), false, 'both units')
  const customer = { customer: { refunded_cents: 900000 }, refund: half }
  assert.equal(confirmed(0, 4000, [customer, half]), false, 'customer total beside the label')
})

test('TP twin: labels that explain the growth in major units confirm', () => {
  const half = { amount_cents: 7000 }
  assert.equal(confirmed(0, 140, [half, half]), true, 'split')
  assert.equal(confirmed(60, 140, [{ amount_cents: 8000 }]), true, 'refund before the window')
  assert.equal(confirmed(0, 140, [{ amount: 140, amount_cents: 14000 }]), true, 'both units')
  const running = [{ refunded_cents: 6000 }, { refunded_cents: 14000 }]
  assert.equal(confirmed(0, 140, running), true, 'running totals')
})
