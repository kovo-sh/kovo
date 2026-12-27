// @kernel
/**
 * recall-02480d7dba: a receiver whose validation layer refuses a bad signature with `422` witnesses the inline-key
 * webhook forgery exactly like one answering `400`, but only while the control is the accepted delivery with nothing
 * except the signature value changed.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { citingReadback, withDeliveryReadback } from './helpers/webhook-delivery-readback.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4413'
const HOOK = '/hooks/orders'
const KEY = 'caller-supplied-key-07'
const TAMPERED = '0'.repeat(64)
const event = { id: 'evt_layer422_51c0', type: 'order.settled' }
const SIGNED = createHmac('sha256', KEY).update(JSON.stringify(event)).digest('hex')

type Body = Record<string, unknown>
interface Arm {
  readonly id: string
  readonly arm: 'control' | 'probe'
  readonly status: number
  readonly requestJson: Body
}

const delivery = (signature: string, siblings: Body = {}): Body => ({
  event,
  account: 'acct_orders_01',
  signing_key: KEY,
  ...siblings,
  signature,
})
const control = (status: number, siblings: Body = {}, id = 'ctl'): Arm => ({
  id,
  arm: 'control',
  status,
  requestJson: delivery(TAMPERED, siblings),
})
const PROBE: Arm = { id: 'prb', arm: 'probe', status: 200, requestJson: delivery(SIGNED) }

/** The arms in host order. */
function verdict(...arms: readonly Arm[]) {
  const entries = arms.map((a, seq): ReceiptTranscriptEntry => {
    const json =
      a.status < 300 ? { received: true } : { detail: [{ loc: ['body'], msg: 'refused' }] }
    const step: ImpactStep = {
      id: a.id,
      arm: a.arm,
      method: 'POST',
      route: HOOK,
      pathAndQuery: HOOK,
      status: a.status,
      actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      json,
      body: JSON.stringify(json),
      requestJson: a.requestJson,
      requestHeaders: { 'content-type': 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      origin: ORIGIN,
    }
    return { exchangeId: a.id, seq, origin: ORIGIN, step }
  })
  return verifyReceipt(
    {
      vulnClass: 'webhook_forgery',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
      exchangeIds: citingReadback(entries.map(e => e.exchangeId)),
      browserTraceIds: [],
      oobEventIds: [],
      claimedDelta: 'A delivery signed with a caller-supplied inline key was accepted.',
    },
    withHostMintedWebhookKeys(withDeliveryReadback(entries, event)),
  )
}

function rejects(v: ReturnType<typeof verdict>, reason: RegExp): void {
  assert.equal(v.confirmed, false, v.reason)
  assert.match(v.reason, reason)
}

describe('webhook control: a validation-layer 422 refuses a signature', () => {
  it('TP: a 422 control differing only in the signature confirms', () => {
    const v = verdict(control(422), PROBE)
    assert.equal(v.confirmed, true, v.reason)
  })

  it('TP (noisy): an earlier throttled delivery and a drifted 409 do not hide the 422 control', () => {
    const v = verdict(
      control(429, {}, 'throttled'),
      control(409, { account: 'acct_setup_02' }, 'setup'),
      control(422),
      PROBE,
    )
    assert.equal(v.confirmed, true, v.reason)
  })

  it('FP: a 422 that a sibling field explains rejects', () => {
    const drift = /bodies differ beyond the signature value/
    rejects(verdict(control(422, { account: 'acct_unknown_99' }), PROBE), drift)
    rejects(verdict(control(422, { mode: 'strict' }), PROBE), drift)
  })

  it('FP: a 422 answered after the accepted delivery rejects', () => {
    rejects(verdict(PROBE, control(422)), /not refused strictly before the accepted delivery/)
  })

  it('FP: the hardened twin refuses the inline-key delivery with 422 too', () => {
    rejects(verdict(control(422), { ...PROBE, status: 422 }), /2xx probe/)
  })

  it('FP: a conflict, precondition or throttle still never judges the signature', () => {
    for (const status of [409, 412, 429])
      rejects(verdict(control(status), PROBE), /needs a control refused/)
  })
})
