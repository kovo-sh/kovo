// @kernel
/**
 * c60-d967993090 (after c60-06f1156c4b): a receiver that checks the signature first and the key second refuses a bad
 * signature with `401`, then answers a delivery under an unknown key `200` so the sender does not retry, and drops it.
 * It may say so in any words or not at all, so no answer proves an effect: only a readback bound to the delivery does.
 */
import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { test } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
} from '../src/server/kernel/support/bounded-json-walk.ts'
import { citingReadback, withDeliveryReadback } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const HOOK = '/hooks/inbound'
const EVENT = { id: 'evt_un_5b20d9e4', type: 'invoice.paid' }
const KEY = createHash('sha256').update('minted key').digest('hex')
const UNSIGNED = { event: EVENT, signing_key: KEY }

const entryOf = (id: string, over: Partial<ImpactStep>): ReceiptTranscriptEntry => {
  const step: ImpactStep = {
    ...{ id, arm: 'setup', method: 'POST', route: HOOK, pathAndQuery: HOOK },
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    ...{ status: 200, requestHeaders: {}, json: { ok: 7 }, body: '{"ok":7}', origin: ORIGIN },
    responseHeaders: { 'content-type': 'application/json' },
    ...over,
  }
  return { exchangeId: id, seq: 0, origin: ORIGIN, step }
}
const delivery = (
  arm: 'control' | 'probe',
  answer: unknown = { received: true },
): ReceiptTranscriptEntry => {
  const ok = arm === 'probe'
  const valid = createHmac('sha256', KEY).update(JSON.stringify(EVENT)).digest('hex')
  const json = (ok ? answer : { error: 'bad signature' }) as ImpactStep['json']
  return entryOf(arm, {
    ...{ arm, status: ok ? 200 : 401 },
    requestJson: { ...UNSIGNED, signature: ok ? valid : '0'.repeat(64) },
    ...{ json, body: JSON.stringify(json) },
  })
}

const receipt = {
  vulnClass: 'webhook_forgery' as const,
  target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
  exchangeIds: ['control', 'probe'],
  browserTraceIds: [],
  oobEventIds: [],
  claimedDelta: 'A delivery signed with a sender-chosen inline key was accepted.',
}
const answered = (answer: unknown): ReceiptTranscriptEntry[] =>
  [delivery('control'), delivery('probe', answer)].map((e, i) => ({ ...e, seq: i + 1 }))
const judge = (answer: unknown) =>
  verifyReceipt(receipt, withHostMintedWebhookKeys(answered(answer)))
/** The same deliveries to a receiver whose delivery list lacks the event before them and returns it after them. */
const judgeStored = (answer: unknown) =>
  verifyReceipt(
    { ...receipt, exchangeIds: citingReadback(receipt.exchangeIds) },
    withHostMintedWebhookKeys(withDeliveryReadback(answered(answer), EVENT)),
  )

const DROPPED: readonly unknown[] = [
  { received: true, processed: false, reason: 'unknown signing key' },
  { ok: true, accepted: false },
  { success: true, result: { processed: false } },
  { received: true, processed: 'false' },
  { received: true, processed: 'ignored' },
  { received: true, processed: '' },
  { ok: true, processed: 0 },
  { ok: true, processed: null },
  { ok: true, processed: [] },
  { ok: true, processed: [[null]] },
  { ok: true, accepted: [false] },
  // A denial before the positive, and one below the depth the reader used to stop at.
  { processed: false, received: true },
  { ok: true, a: { b: { c: { d: { e: { processed: false } } } } } },
  // The same drop in other words.
  { received: true, ignored: true },
  { received: true, skipped: true },
  { received: true, status: 'ignored', reason: 'unknown signing key' },
  { received: true, error: 'unknown signing key' },
  { ok: true, message: 'event ignored: unknown key' },
  { ok: true, verified: false },
  { success: true, handled: false },
]
const nested = (levels: number): unknown => (levels === 0 ? 1 : { a: nested(levels - 1) })
/** Answers past a walk ceiling. */
const OVER_BUDGET: readonly (readonly [string, unknown])[] = [
  ['nodes', { ok: true, rows: Array.from({ length: KERNEL_JSON_WALK_MAX_NODES }, () => 1) }],
  ['depth', { ok: true, a: nested(KERNEL_JSON_WALK_MAX_DEPTH) }],
]
for (const answer of DROPPED)
  test(`FP: acknowledged but not processed: ${JSON.stringify(answer)}`, () => {
    const v = judge(answer)
    assert.equal(v.confirmed, false, v.reason)
    assert.deepEqual(v.evidence, { rejectedBy: 'webhook_effect_unbound' })
  })
for (const [ceiling, answer] of OVER_BUDGET)
  test(`FP: a positive acknowledgement past the ${ceiling} ceiling is unread`, () => {
    const v = judge(answer)
    assert.equal(v.confirmed, false, v.reason)
    assert.deepEqual(v.evidence, { rejectedBy: 'webhook_effect_unbound' })
  })
/** Affirmative answers. A receiver that dropped the delivery may send each of them. */
const AFFIRMED: readonly unknown[] = [
  { received: true },
  { ok: true },
  { received: true, processed: true },
  { ok: true, processed: 1 },
  { ok: true, accepted: { id: 'evt_1' } },
]
for (const answer of AFFIRMED) {
  test(`FP: ${JSON.stringify(answer)} without a readback is no effect`, () => {
    const v = judge(answer)
    assert.equal(v.confirmed, false, v.reason)
    assert.deepEqual(v.evidence, { rejectedBy: 'webhook_effect_unbound' })
  })
  test(`TP twin: ${JSON.stringify(answer)} confirms once the stored delivery is read back`, () => {
    const v = judgeStored(answer)
    assert.equal(v.confirmed, true, v.reason)
  })
}
