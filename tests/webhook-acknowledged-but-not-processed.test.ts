// @kernel
/**
 * c60-06f1156c4b: a receiver that checks the signature first and the key second refuses a bad signature with `401`, then
 * acknowledges a delivery under an unknown key with `200` so the sender does not retry, and drops it. The body says so
 * (`processed: false`), yet `received: true` alone passes the effect gate and `webhook_forgery` confirms.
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
const judge = (answer: unknown) =>
  verifyReceipt(
    receipt,
    withHostMintedWebhookKeys(
      [delivery('control'), delivery('probe', answer)].map((e, i) => ({ ...e, seq: i + 1 })),
    ),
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
]
const nested = (levels: number): unknown => (levels === 0 ? 1 : { a: nested(levels - 1) })
/** Past a walk ceiling the unseen rest may deny the delivery. */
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
const PROCESSED: readonly unknown[] = [
  { received: true },
  { received: true, processed: true },
  { ok: true, processed: 1 },
  { ok: true, accepted: { id: 'evt_1' } },
]
for (const answer of PROCESSED)
  test(`TP twin: ${JSON.stringify(answer)} confirms`, () => {
    const v = judge(answer)
    assert.equal(v.confirmed, true, v.reason)
  })
