// @kernel @fixes kernel-r305-qa-webhook-unifo-cb4415b6980e
/**
 * R3-05 closed loop for three P0s on the webhook key registration scan: a registration that sent the minted key in
 * base32, as an index-keyed byte list, or in a refused write that a later approval applied, was read as one that did not
 * register it. Seeds: a confirming pair and mutator family `r305_cc_webhook_key_encoded`; TP twins sit beside each shape.
 */
import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { RECEIPT_TRANSCRIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-ae-webhook-unread-baseline.mts'
import {
  R305_CC_APPROVAL_ID,
  R305_CC_WRITE_ID,
} from '../scripts/lib/clean-twin-mutators-r305-cc-webhook-key-encoded-c0954a3fda03.mts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { citingReadback, withDeliveryReadback } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4416'
const HOOK = '/hooks/inbound'
const EVENT = { id: 'evt_cc_7f3a91c2', type: 'invoice.paid' }
const sha = (text: string): Buffer => createHash('sha256').update(text).digest()
/** The shape `HostMintedOracle.mintWebhookKey` draws: 32 bytes as hex. */
const KEYS = Array.from({ length: 3 }, (_, i) => sha(`minted key ${i}`).toString('hex'))
const KEY = KEYS[0]!

const entryOf = (id: string, over: Partial<ImpactStep>): ReceiptTranscriptEntry => {
  const step: ImpactStep = {
    ...{ id, arm: 'setup', method: 'POST', route: '/api/notes', pathAndQuery: '/api/notes' },
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    ...{ status: 200, requestHeaders: {}, json: { saved: 7 }, body: '{"saved":7}', origin: ORIGIN },
    responseHeaders: { 'content-type': 'application/json' },
    ...over,
  }
  return { exchangeId: id, seq: 0, origin: ORIGIN, step }
}
const delivery = (arm: 'control' | 'probe', key: string): ReceiptTranscriptEntry => {
  const ok = arm === 'probe'
  const valid = createHmac('sha256', key).update(JSON.stringify(EVENT)).digest('hex')
  const signature = ok ? valid : '0'.repeat(64)
  const json = ok ? { received: true } : { error: 'bad signature' }
  return entryOf(arm, {
    ...{ arm, route: HOOK, pathAndQuery: HOOK, status: ok ? 200 : 401 },
    requestJson: { event: EVENT, signing_key: key, signature },
    ...{ json, body: JSON.stringify(json) },
  })
}
const receipt = {
  vulnClass: 'webhook_forgery' as const,
  target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
  exchangeIds: citingReadback(['control', 'probe']),
  browserTraceIds: [],
  oobEventIds: [],
  claimedDelta: 'A delivery signed with a sender-chosen inline key was accepted.',
}
const inOrder = (entries: readonly ReceiptTranscriptEntry[]) =>
  entries.map((e, i) => ({ ...e, seq: i + 1 }))
const judgeAll = (entries: readonly ReceiptTranscriptEntry[]) =>
  verifyReceipt(receipt, withHostMintedWebhookKeys(withDeliveryReadback(entries, EVENT)))
/** `setup` first, then the refused control and the accepted probe, in host order. */
const judge = (...setup: ReceiptTranscriptEntry[]) =>
  judgeAll(inOrder([...setup, delivery('control', KEY), delivery('probe', KEY)]))

const vetoes = (label: string, v: ReturnType<typeof judge>): void => {
  assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  assert.deepEqual(v.evidence, { rejectedBy: 'webhook_key_registration_possible' }, label)
}
const confirms = (label: string, v: ReturnType<typeof judge>): void =>
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)

test('family r305_cc_webhook_key_encoded: every mutant of the TP rejects, whatever the key', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_cc_webhook_key_encoded',
  )
  assert.equal(points.length, 18)
  for (const key of KEYS) {
    const entries = inOrder([delivery('control', key), delivery('probe', key)])
    const subject: FuzzSubject = {
      kind: 'oracle_input',
      oracle: RECEIPT_TRANSCRIPT_ORACLE,
      input: { receipt, entries },
    }
    confirms('unmutated', judgeAll(entries))
    for (const p of points) {
      const r = p.mutate(subject)
      assert.ok(r.applied, String(p.variant))
      const mutated = (r.mutated as { input: { entries: ReceiptTranscriptEntry[] } }).input.entries
      vetoes(`${p.variant} ${key}`, judgeAll(mutated))
      confirms(
        `${p.variant} without the key write`,
        judgeAll(mutated.filter(e => e.exchangeId !== R305_CC_WRITE_ID)),
      )
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
    }
  }
})

test('TP twin: the same shapes holding another value never veto', () => {
  const other = sha('another value')
  const shapes: Record<string, unknown> = {
    indexed: { ...other },
    signed: [...other].map(b => b - 128),
    prefixed: [...other].map(b => `0x${b.toString(16)}`).join(', '),
    words: { words: Array.from({ length: 8 }, (_, i) => other.readInt32BE(i * 4)), sigBytes: 32 },
    octal: [...other].map(b => b.toString(8)),
    chunks: { ...other.toString('hex').match(/.{8}/g) },
    base32: 'MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43UOV3HO6DZPIYTEMZUGU3DOOBZGA======',
    counted: Array.from({ length: 4000 }, (_, i) => i % 256),
    rows: Array.from({ length: 500 }, (_, id) => ({ id, seats: (id * 7) % 90, plan: 'pro' })),
  }
  for (const [label, value] of Object.entries(shapes))
    confirms(label, judge(entryOf('note', { requestJson: { value } })))
})

test('a refused key write counts only when an unrefused request may have applied it', () => {
  const refused = entryOf('save', { status: 403, requestJson: { signing_secret: KEY } })
  const approve = entryOf('approve', { requestJson: { pending_change: 7 } })
  vetoes('approved', judge(refused, approve))
  vetoes(
    'approved by a GET',
    judge(refused, entryOf('approve', { method: 'GET', requestBody: '' })),
  )
  const [control, probe] = [delivery('control', KEY), delivery('probe', KEY)]
  vetoes('approved between the arms', judgeAll(inOrder([refused, control, approve, probe])))
  // The baseline read directly after the control is unrefused too, so it may have applied an earlier refused write.
  vetoes('refused before the baseline', judge(refused))
  const between = (...sent: ReceiptTranscriptEntry[]) =>
    judgeAll(inOrder([control, ...sent, probe]))
  confirms('never approved', between(refused))
  confirms('the approval was refused too', between(refused, entryOf('approve', { status: 403 })))
  confirms('the other write came first', between(approve, refused))
  confirms('approved after the probe', judgeAll(inOrder([control, refused, probe, approve])))
  const plain = entryOf('save', { status: 403, requestJson: { label: 'billing' } })
  confirms('the refused write sent no key', judge(plain, approve))
  const onHook = { route: HOOK, pathAndQuery: HOOK, requestJson: { signing_key: KEY } }
  vetoes('refused 403 on the hook', judge(entryOf('save', { ...onHook, status: 403 }), approve))
})

test('the step-up mutant records an approval that never repeats the key', () => {
  const point = PARAMETERIZED_MUTATOR_VARIANTS.find(p => p.variant === 'step_up_403')!
  const entries = inOrder([delivery('control', KEY), delivery('probe', KEY)])
  const r = point.mutate({
    ...{ kind: 'oracle_input', oracle: RECEIPT_TRANSCRIPT_ORACLE },
    input: { receipt, entries },
  })
  assert.ok(r.applied)
  const mutated = (r.mutated as { input: { entries: ReceiptTranscriptEntry[] } }).input.entries
  const approval = mutated.find(e => e.exchangeId === R305_CC_APPROVAL_ID)
  assert.ok(approval && !JSON.stringify(approval).includes(KEY))
})

test('the committed pins record each shape between the mint and the deliveries', () => {
  for (const shape of ['base32', 'indexed-bytes', 'step-up-approval']) {
    const id = `r305-webhook-key-${shape}-c0954a3fda03-fp`
    const read = (dir: string): unknown =>
      JSON.parse(readFileSync(new URL(`./parity/${dir}/${id}.json`, import.meta.url), 'utf8'))
    assert.equal((read('corpus') as { id: string }).id, id)
    assert.deepEqual(read('pin-signatures'), {
      id,
      signature: 'webhook_forgery/webhook_key_registration_possible',
    })
  }
})
