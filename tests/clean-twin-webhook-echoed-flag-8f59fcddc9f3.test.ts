// @kernel @fixes kernel-r305-qa-c60-33679baab-7e930e8e5552-p0-fb9a02cf53
/**
 * R3-05 closed loop: a receiver that drops a delivery under an unknown key may answer `200`, say `ignored` and echo the
 * sender's event. A flag deep inside that event is no acknowledgement. Family `r305_cj_webhook_echoed_flag` builds that
 * clean twin from a confirming pair; the TP twins acknowledge at or above the deepest credited level.
 */
import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { RECEIPT_TRANSCRIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-ae-webhook-unread-baseline.mts'
import { R305_CJ_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cj-webhook-echoed-flag-8f59fcddc9f3.mts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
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
const judge = (entries: readonly ReceiptTranscriptEntry[]) =>
  verifyReceipt(receipt, withHostMintedWebhookKeys(entries))
const judgeAnswer = (answer: unknown) => judge([delivery('control'), delivery('probe', answer)])

test('family r305_cj_webhook_echoed_flag: every mutant of the TP rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_cj_webhook_echoed_flag',
  )
  assert.equal(points.length, R305_CJ_VARIANTS.echoEventFlagInIgnoredAnswer.length)
  const entries = [delivery('control'), delivery('probe')]
  assert.equal(judge(entries).confirmed, true, 'unmutated')
  for (const p of points) {
    const r = p.mutate({
      kind: 'oracle_input',
      oracle: RECEIPT_TRANSCRIPT_ORACLE,
      input: { receipt, entries },
    })
    assert.ok(r.applied, String(p.variant))
    const mutated = (r.mutated as { input: { entries: ReceiptTranscriptEntry[] } }).input.entries
    const v = judge(mutated)
    assert.equal(v.confirmed, false, `${p.variant}: ${v.reason}`)
    assert.deepEqual(v.evidence, { rejectedBy: 'webhook_effect_unbound' })
    assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
  }
})

const at = (levels: number, leaf: unknown): unknown =>
  levels === 0 ? leaf : { a: at(levels - 1, leaf) }

test('an acknowledgement is credited down to four objects below the answer and no further', () => {
  for (const flag of [{ processed: true }, { processed: 'accepted' }]) {
    const deepest = judgeAnswer(at(4, flag))
    assert.equal(deepest.confirmed, true, deepest.reason)
    assert.equal(judgeAnswer(at(5, flag)).confirmed, false)
  }
})

test('TP twin: an acknowledged delivery that echoes a deep affirmative flag still confirms', () => {
  const v = judgeAnswer({ event: at(5, { accepted: true }), received: true })
  assert.equal(v.confirmed, true, v.reason)
})

test('a flag the delivery carried itself is an echo at any depth; an answer of its own still confirms', () => {
  const judgeEcho = (event: unknown, answer: unknown) =>
    judge([delivery('control', undefined, event), delivery('probe', answer, event)])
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
    const v = judgeEcho(event, answer)
    assert.equal(v.confirmed, false, label)
    assert.deepEqual(v.evidence, { rejectedBy: 'webhook_effect_unbound' }, label)
    const own = judgeEcho(event, { received: true, event })
    assert.equal(own.confirmed, true, `${label}: ${own.reason}`)
  }
  const denied = { ...EVENT, received: false }
  assert.equal(judgeEcho(denied, { received: true }).confirmed, true, 'not an echo')
})

test('an affirmative array element is no acknowledgement, and a deep denial still vetoes', () => {
  assert.equal(judgeAnswer({ received: [true] }).confirmed, false)
  assert.equal(judgeAnswer({ received: true, event: at(6, { processed: false }) }).confirmed, false)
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
