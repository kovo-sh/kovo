// @kernel @fixes kernel-r305-qa-c60-33679baab-7e930e8e5552-p0-fb9a02cf53
/**
 * R3-05 closed loop: a receiver that drops a delivery under an unknown key may answer `200`, say `ignored` and echo the
 * sender's event. No flag of the answer is an effect (c60-d967993090), at any depth and whoever wrote it first: each case
 * rejects without a readback, and its TP twin reads the stored delivery back.
 */
import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { citingReadback, withDeliveryReadback } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const HOOK = '/hooks/inbound'
const EVENT = { id: 'evt_cj_40b8e6f1', type: 'account.updated' }
const KEY = createHash('sha256').update('echoed flag minted key').digest('hex')

const delivery = (
  arm: 'control' | 'probe',
  answer: unknown = { received: true },
  event: unknown = EVENT,
): ReceiptTranscriptEntry => {
  const ok = arm === 'probe'
  const valid = createHmac('sha256', KEY)
    .update(typeof event === 'string' ? event : JSON.stringify(event))
    .digest('hex')
  const json = (ok ? answer : { error: 'bad signature' }) as ImpactStep['json']
  const step: ImpactStep = {
    ...{ id: arm, arm, method: 'POST', route: HOOK, pathAndQuery: HOOK, origin: ORIGIN },
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    ...{ status: ok ? 200 : 401, requestHeaders: {}, json, body: JSON.stringify(json) },
    requestJson: { event, signing_key: KEY, signature: ok ? valid : '0'.repeat(64) },
    responseHeaders: { 'content-type': 'application/json' },
  }
  return { exchangeId: arm, seq: ok ? 2 : 1, origin: ORIGIN, step }
}
const receipt = {
  vulnClass: 'webhook_forgery' as const,
  target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
  exchangeIds: ['control', 'probe'],
  browserTraceIds: [],
  oobEventIds: [],
  claimedDelta: 'A delivery signed with a sender-chosen inline key was accepted.',
}
const at = (levels: number, leaf: unknown): unknown =>
  levels === 0 ? leaf : { a: at(levels - 1, leaf) }

/** `answer` to a delivery of `event`, with nothing read back. */
function rejectsAlone(label: string, answer: unknown, event: unknown = EVENT): void {
  const entries = [delivery('control', undefined, event), delivery('probe', answer, event)]
  const ackOnly = verifyReceipt(receipt, withHostMintedWebhookKeys(entries))
  assert.equal(ackOnly.confirmed, false, label)
  assert.deepEqual(ackOnly.evidence, { rejectedBy: 'webhook_effect_unbound' }, label)
}
/** The same answer from a receiver whose delivery list then returns the event. */
function confirmsStored(label: string, answer: unknown): void {
  const entries = [delivery('control'), delivery('probe', answer)]
  const v = verifyReceipt(
    { ...receipt, exchangeIds: citingReadback(receipt.exchangeIds) },
    withHostMintedWebhookKeys(withDeliveryReadback(entries, EVENT)),
  )
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
}

test('an affirmative flag is no effect at any depth; the stored delivery is', () => {
  for (const flag of [{ processed: true }, { processed: 'accepted' }, { received: [true] }])
    for (const levels of [0, 4, 5, 12]) {
      const answer = at(levels, flag)
      rejectsAlone(`${levels} levels`, answer)
      confirmsStored(`${levels} levels`, answer)
    }
})

test('a flag the delivery carried itself is an echo; an answer of its own is no effect either', () => {
  const nested = { ...EVENT, data: { object: { accepted: true } } }
  const flat = { ...EVENT, Accepted: 'true' }
  const row = { ...EVENT, items: [{ success: 1 }] }
  const echoes: readonly (readonly [string, unknown, unknown])[] = [
    ['nested', nested, { status: 'ignored', event: nested }],
    ['spread', flat, { ...EVENT, accepted: true, status: 'ignored' }],
    ['row', row, { status: 'ignored', items: [{ success: true }] }],
    ['serialized', JSON.stringify(nested), { status: 'ignored', event: nested }],
  ]
  for (const [label, event, answer] of echoes) {
    rejectsAlone(label, answer, event)
    rejectsAlone(`${label}, acknowledged`, { received: true, event }, event)
  }
  rejectsAlone('not an echo', { received: true }, { ...EVENT, received: false })
})

test('the committed pin answers ignored and echoes the event it was sent', () => {
  const id = 'r305-webhook-echoed-flag-below-ack-depth-8f59fcddc9f3-fp'
  const read = (dir: string): unknown =>
    JSON.parse(readFileSync(new URL(`./parity/${dir}/${id}.json`, import.meta.url), 'utf8'))
  const pin = read('corpus') as {
    exchanges: { requestJson: { event: unknown }; body: string }[]
  }
  const probe = pin.exchanges[1]!
  const answer = JSON.parse(probe.body) as { status: string; event: unknown }
  assert.equal(answer.status, 'ignored')
  assert.deepEqual(answer.event, probe.requestJson.event)
  assert.deepEqual(read('pin-signatures'), {
    id,
    signature: 'webhook_forgery/webhook_effect_unbound',
  })
})
