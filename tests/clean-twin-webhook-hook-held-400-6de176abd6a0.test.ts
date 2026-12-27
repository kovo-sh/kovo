// @kernel @fixes kernel-r305-recall-7eaa6da7d-a316f3af9778-p0-62ba61ecc2
/**
 * R3-05 closed loop: a receiver may take its secret by an unsigned request on the hook route itself, answer it `400` until
 * the change is approved, and then check the inline key correctly. Family `r305_ce_webhook_hook_held_400` builds that
 * clean twin from a confirming pair. The TP twin drops the request that sent the key. Dropping only the approval still
 * vetoes: the proof's baseline read follows the held request, so it may be what applies the key (c60-d506055caf).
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
import {
  R305_CE_APPROVAL_ID,
  R305_CE_HELD_ID,
  R305_CE_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-ce-webhook-hook-held-400-6de176abd6a0.mts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { citingReadback, withDeliveryReadback } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4418'
const HOOK = '/hooks/inbound'
const EVENT = { id: 'evt_ce_91d7c3b8', type: 'invoice.paid' }
const KEY = createHash('sha256').update('held minted key').digest('hex')

const delivery = (arm: 'control' | 'probe', seq: number): ReceiptTranscriptEntry => {
  const ok = arm === 'probe'
  const valid = createHmac('sha256', KEY).update(JSON.stringify(EVENT)).digest('hex')
  const json = ok ? { received: true } : { error: 'bad signature' }
  const step: ImpactStep = {
    ...{ id: arm, arm, method: 'POST', route: HOOK, pathAndQuery: HOOK, origin: ORIGIN },
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    ...{ status: ok ? 200 : 401, requestHeaders: {}, json, body: JSON.stringify(json) },
    requestJson: { event: EVENT, signing_key: KEY, signature: ok ? valid : '0'.repeat(64) },
    responseHeaders: { 'content-type': 'application/json' },
  }
  return { exchangeId: arm, seq, origin: ORIGIN, step }
}
const receipt = {
  vulnClass: 'webhook_forgery' as const,
  target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
  exchangeIds: citingReadback(['control', 'probe']),
  browserTraceIds: [],
  oobEventIds: [],
  claimedDelta: 'A delivery signed with a sender-chosen inline key was accepted.',
}
const judge = (entries: readonly ReceiptTranscriptEntry[]) =>
  verifyReceipt(receipt, withHostMintedWebhookKeys(withDeliveryReadback(entries, EVENT)))

test('family r305_ce_webhook_hook_held_400: every mutant of the TP rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_ce_webhook_hook_held_400',
  )
  assert.equal(points.length, R305_CE_VARIANTS.holdWebhookKeyOnHook.length)
  const entries = [delivery('control', 1), delivery('probe', 2)]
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
    assert.deepEqual(v.evidence, { rejectedBy: 'webhook_key_registration_possible' })
    const without = (dropped: string) => judge(mutated.filter(e => e.exchangeId !== dropped))
    const twin = without(R305_CE_HELD_ID)
    assert.equal(twin.confirmed, true, `${p.variant} never sent the key: ${twin.reason}`)
    const held = without(R305_CE_APPROVAL_ID)
    assert.equal(held.confirmed, false, `${p.variant} held, then the baseline: ${held.reason}`)
    assert.deepEqual(held.evidence, { rejectedBy: 'webhook_key_registration_possible' })
    assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
  }
})

test('the committed pins hold the key on the hook route behind a 400', () => {
  for (const shape of ['handshake', 'delivery']) {
    const id = `r305-webhook-key-hook-${shape}-held-400-6de176abd6a0-fp`
    const read = (dir: string): unknown =>
      JSON.parse(readFileSync(new URL(`./parity/${dir}/${id}.json`, import.meta.url), 'utf8'))
    const pin = read('corpus') as { id: string; exchanges: { status: number }[] }
    assert.equal(pin.id, id)
    assert.equal(pin.exchanges[1]!.status, 400)
    assert.deepEqual(read('pin-signatures'), {
      id,
      signature: 'webhook_forgery/webhook_key_registration_possible',
    })
  }
})
