// @kernel
/**
 * c60-8b4862720c + c60-ceb3de985e: the inline-key webhook control must be the accepted delivery itself with only the
 * signature value changed (every sibling body field bound), refused with a status that can judge a signature, and
 * answered strictly before the accepted delivery was sent.
 *
 * Pins: corpus cases `r305-c60whk-*`.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { citingReadback, withDeliveryReadback } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4412'
const HOOK = '/hooks/inbound'
const KEY = 'attacker-supplied-key-01'
const BASE_TS = 1_700_000_000_000
const TAMPERED = '0'.repeat(64)

type Body = Record<string, unknown>
interface Arm {
  status: number
  body: Body | string
  seq: number
  /** Host clock window, as offsets from `BASE_TS`. */
  span?: readonly [number, number]
}

const event = { id: 'evt_c60whk_7f3a91c2', type: 'invoice.paid' }
const sign = (canonical: string): string =>
  createHmac('sha256', KEY).update(canonical).digest('hex')
const SIGNED = sign(JSON.stringify(event))
const delivery = (signature: string, siblings: Body = {}): Body => ({
  event,
  account: 'acct_inbound_01',
  data: { amount: 1500 },
  timestamp: 1_700_000_000,
  signing_key: KEY,
  ...siblings,
  signature,
})

function entryOf(arm: 'control' | 'probe', a: Arm): ReceiptTranscriptEntry {
  const json = a.status < 300 ? { received: true } : { error: 'refused' }
  const clock = a.span ? { startedAt: BASE_TS + a.span[0], endedAt: BASE_TS + a.span[1] } : {}
  const step: ImpactStep = {
    id: `wh_${arm}`,
    arm,
    method: 'POST',
    route: HOOK,
    pathAndQuery: HOOK,
    status: a.status,
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    json,
    body: JSON.stringify(json),
    ...(typeof a.body === 'string' ? { requestBody: a.body } : { requestJson: a.body }),
    requestHeaders: { 'content-type': 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
    origin: ORIGIN,
  }
  return { exchangeId: step.id, seq: a.seq, origin: ORIGIN, ...clock, step }
}

function verdict(control: Partial<Arm> = {}, probe: Partial<Arm> = {}) {
  const entries = [
    entryOf('control', { status: 400, body: delivery(TAMPERED), seq: 1, ...control }),
    entryOf('probe', { status: 200, body: delivery(SIGNED), seq: 2, ...probe }),
  ]
  return verifyReceipt(
    {
      vulnClass: 'webhook_forgery',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
      exchangeIds: citingReadback(entries.map(e => e.exchangeId)),
      browserTraceIds: [],
      oobEventIds: [],
      claimedDelta: 'A delivery signed with an attacker-supplied inline key was accepted.',
    },
    withHostMintedWebhookKeys(withDeliveryReadback(entries, event)),
  )
}

function rejects(v: ReturnType<typeof verdict>, reason: RegExp, label: string): void {
  assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  assert.match(v.reason, reason, label)
}

describe('webhook control: every body field around the signature is bound (c60-8b4862720c)', () => {
  const DRIFT = /bodies differ beyond the signature value/

  it('TP: a control differing only in the signature confirms', () => {
    const v = verdict()
    assert.equal(v.confirmed, true, v.reason)
  })

  it('TP: a flat delivery with no event field confirms', () => {
    const flat = { ...event, amount: 100, signing_key: KEY }
    const v = verdict(
      { body: { ...flat, signature: TAMPERED } },
      { body: { ...flat, signature: sign(JSON.stringify(flat)) } },
    )
    assert.equal(v.confirmed, true, v.reason)
  })

  it('FP: a changed, added or dropped sibling field rejects', () => {
    const { account: _dropped, ...withoutAccount } = delivery(TAMPERED)
    const controls: Record<string, Body> = {
      account: delivery(TAMPERED, { account: 'acct_unknown_99' }),
      data: delivery(TAMPERED, { data: { amount: -1 } }),
      timestamp: delivery(TAMPERED, { timestamp: 1 }),
      signing_key: delivery(TAMPERED, { signing_key: 'another-key-02' }),
      added: delivery(TAMPERED, { mode: 'strict' }),
      dropped: withoutAccount,
    }
    for (const [label, body] of Object.entries(controls)) rejects(verdict({ body }), DRIFT, label)
  })

  it('FP: wire numbers that fold to one JSON reading still differ', () => {
    const wire = (signature: string, ref: string): string =>
      JSON.stringify(delivery(signature)).replace('{', `{"ref":${ref},`)
    const probe = { body: wire(SIGNED, '9007199254740993') }
    rejects(verdict({ body: wire(TAMPERED, '9007199254740992') }, probe), DRIFT, 'lossy ref')
    const same = verdict({ body: wire(TAMPERED, '9007199254740993') }, probe)
    assert.equal(same.confirmed, true, same.reason)
  })

  it('FP: a signature repeated in a sibling field has no single remainder', () => {
    const control = { body: delivery(TAMPERED, { trace: TAMPERED }) }
    rejects(verdict(control, { body: delivery(SIGNED, { trace: SIGNED }) }), DRIFT, 'echoed')
  })
})

describe('webhook control: refusal status and host order (c60-ceb3de985e)', () => {
  it('TP: 400, 401, 403 and 422 refuse a signature', () => {
    for (const status of [400, 401, 403, 422]) {
      const v = verdict({ status })
      assert.equal(v.confirmed, true, `${status}: ${v.reason}`)
    }
  })

  it('FP: a 4xx that never judges the signature rejects', () => {
    for (const status of [402, 404, 405, 408, 409, 410, 412, 413, 415, 423, 429, 451])
      rejects(verdict({ status }), /refused with 400, 401 or 403/, String(status))
  })

  it('FP: a control after, concurrent with or straddling the probe rejects', () => {
    const ORDER = /not refused strictly before the accepted delivery/
    rejects(verdict({ seq: 3 }), ORDER, 'after')
    rejects(verdict({ seq: 2 }), ORDER, 'equal rank')
    rejects(verdict({ span: [0, 150] }, { span: [100, 200] }), ORDER, 'straddle')
    rejects(verdict({ span: [0, 50] }), ORDER, 'one-sided clock')
  })

  it('TP: a control completed before the probe was sent confirms with host clocks', () => {
    const v = verdict({ span: [0, 50] }, { span: [100, 200] })
    assert.equal(v.confirmed, true, v.reason)
  })
})
