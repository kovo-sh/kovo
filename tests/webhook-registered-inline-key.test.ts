// @kernel
/**
 * The inline-key webhook rule confirms "signed with a sender-chosen key". A receiver that checks the inline key against
 * the secret it issued, and then the HMAC, is correct: a delivery under the registered key proves no sender choice.
 * Every status below is computed by one receiver model, so the strict and trusting twins differ only in that key check.
 * A confirmation therefore needs a key the host minted (`HostMintedOracle.mintWebhookKey`), stamped on the delivery, and
 * no recorded request between that mint and the probe that may have sent the key, in any encoding.
 */
import assert from 'node:assert/strict'
import { createHmac, randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import type { HostMintedWebhookKey } from '../src/server/core/receipts/receipt-records.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  defaultHostMintedOracle,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { evaluateTerminalOracle } from '../src/server/terminal-oracle-registry.ts'
import { citingReadback, withDeliveryReadback } from './helpers/webhook-delivery-readback.ts'

const ORIGIN = 'http://127.0.0.1:4413'
const HOOK = '/hooks/inbound'
const BASE_TS = 1_700_000_000_000
const RUN_ID = `webhook_registered_${randomUUID()}`
const REGISTERED_KEY = 'whsec_issued_4b7d19e2c6'
/** Strictly after the first recorded exchange ended (`BASE_TS + 20`) and before the second was sent (`BASE_TS + 100`). */
const MINTED_AT = BASE_TS + 50
const MINTED = defaultHostMintedOracle.mintWebhookKey({ runId: RUN_ID }, { mintedAtMs: MINTED_AT })
const SENDER_KEY = MINTED.key
const EVENT = { id: 'evt_reg_7f3a91c2', type: 'invoice.paid' }
const ALTERED = '0'.repeat(64)

type Receiver = 'checks_registered_key' | 'trusts_inline_key'
interface Sent {
  readonly id: string
  readonly arm: ImpactStep['arm']
  readonly path: string
  readonly requestJson: Record<string, unknown>
  readonly status: number
  readonly json: Record<string, unknown>
}

const sign = (key: string, event: object): string =>
  createHmac('sha256', key).update(JSON.stringify(event)).digest('hex')

/** The 2xx response that issues the integration secret to principal_a. */
const issued: Sent = {
  id: 'issue',
  arm: 'setup',
  path: '/api/integrations',
  requestJson: { name: 'billing' },
  status: 201,
  json: { id: 'int_5c20e9a1', signing_key: REGISTERED_KEY },
}

function deliver(
  receiver: Receiver,
  id: string,
  arm: ImpactStep['arm'],
  key: string,
  signature: string,
  event = EVENT,
  registered = REGISTERED_KEY,
): Sent {
  const keyOk = receiver === 'trusts_inline_key' || key === registered
  const accepted = keyOk && signature === sign(key, event)
  return {
    id,
    arm,
    path: HOOK,
    requestJson: { event, signing_key: key, signature },
    status: accepted ? 200 : 401,
    json: accepted ? { received: true } : { error: 'bad signature' },
  }
}

const pair = (receiver: Receiver, key: string, registered?: string): Sent[] => [
  deliver(receiver, 'ctl', 'control', key, ALTERED, EVENT, registered),
  deliver(receiver, 'prb', 'probe', key, sign(key, EVENT), EVENT, registered),
]

/** The stamp the prove host puts on a delivery carrying the key it minted. */
function stampFor(exchangeId: string, minted: HostMintedWebhookKey): HostMintedWebhookKey {
  const bound = defaultHostMintedOracle.bindWebhookKeyToExchange(minted, {
    origin: ORIGIN,
    method: 'POST',
    route: HOOK,
    exchangeId,
  })
  assert.ok(bound, exchangeId)
  return bound
}
/** The honest host stamps exactly the exchanges that sent its own key. */
const hostStamp = (s: Sent): HostMintedWebhookKey | null =>
  s.requestJson.signing_key === MINTED.key ? stampFor(s.id, MINTED) : null

/** Judged by the prove host's own kernel entry point, pre-oracle spec stages included. */
function verdictOf(sent: readonly Sent[], stampOf = hostStamp) {
  const recorded = sent.map((s, i): ReceiptTranscriptEntry => {
    const clock = { startedAt: BASE_TS + i * 100, endedAt: BASE_TS + i * 100 + 20 }
    const step: ImpactStep = {
      id: s.id,
      arm: s.arm,
      method: 'POST',
      route: s.path,
      pathAndQuery: s.path,
      status: s.status,
      actor: {
        handle: 'principal_a',
        role: null,
        tenant: null,
        auth: 'unknown',
        sameSite: null,
      },
      requestJson: s.requestJson,
      requestHeaders: { 'content-type': 'application/json' },
      json: s.json,
      body: JSON.stringify(s.json),
      responseHeaders: { 'content-type': 'application/json' },
      origin: ORIGIN,
      ...clock,
    }
    const hostWebhookKey = stampOf(s)
    return {
      exchangeId: s.id,
      seq: i + 1,
      origin: ORIGIN,
      ...clock,
      step,
      ...(hostWebhookKey ? { hostWebhookKey } : {}),
    }
  })
  const entries = withDeliveryReadback(recorded, EVENT)
  const request = {
    kind: 'single_hop' as const,
    receipt: {
      vulnClass: 'webhook_forgery',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
      exchangeIds: citingReadback(['ctl', 'prb']),
      claimedDelta: 'A delivery signed with a sender-chosen inline key was accepted.',
      expectControlDenied: true,
    },
  }
  const log = HostFactLog.fromTranscript({ entries, runId: RUN_ID })
  return evaluateTerminalOracle(log, request, { runId: RUN_ID })
}

function rejects(v: ReturnType<typeof verdictOf>, code: string, label: string): void {
  assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  assert.deepEqual(v.evidence, { rejectedBy: code }, label)
}

describe('inline-key webhook: the accepted key must be sender-chosen', () => {
  test('TP twin: a receiver that trusts any inline key confirms under a key it never issued', () => {
    const sent = [issued, ...pair('trusts_inline_key', SENDER_KEY)]
    assert.deepEqual(
      sent.map(s => s.status),
      [201, 401, 200],
    )
    const v = verdictOf(sent)
    assert.equal(v.confirmed, true, v.reason)
  })

  test('the strict receiver refuses a sender-chosen key, so that pair never confirms', () => {
    const sent = [issued, ...pair('checks_registered_key', SENDER_KEY)]
    assert.deepEqual(
      sent.map(s => s.status),
      [201, 401, 401],
    )
    assert.equal(verdictOf(sent).confirmed, false)
  })

  test('FP: a key the app issued earlier in the transcript is not sender-chosen', () => {
    const sent = [issued, ...pair('checks_registered_key', REGISTERED_KEY)]
    assert.deepEqual(
      sent.map(s => s.status),
      [201, 401, 200],
    )
    rejects(verdictOf(sent), 'webhook_key_not_host_minted', 'strict receiver, issued key')
  })

  test('FP: an issued key rejects even when no recorded exchange shows the issuance', () => {
    const sent = pair('checks_registered_key', REGISTERED_KEY)
    rejects(verdictOf(sent), 'webhook_key_not_host_minted', 'issuance never recorded')
  })

  test('FP: a stamp for another key never vouches for an issued one', () => {
    const sent = pair('checks_registered_key', REGISTERED_KEY)
    const v = verdictOf(sent, s => stampFor(s.id, MINTED))
    rejects(v, 'webhook_key_not_host_minted', 'stamp of the minted key')
    const relabelled = verdictOf(sent, s => ({ ...stampFor(s.id, MINTED), key: REGISTERED_KEY }))
    rejects(relabelled, 'webhook_key_not_host_minted', 'stamp relabelled with the issued key')
  })

  test('FP: a stamp of another exchange or the unbound root stamp never verifies', () => {
    const sent = pair('trusts_inline_key', SENDER_KEY)
    const moved = verdictOf(sent, () => stampFor('ctl', MINTED))
    rejects(moved, 'webhook_key_not_host_minted', 'control stamp on the probe')
    rejects(
      verdictOf(sent, () => MINTED),
      'webhook_key_not_host_minted',
      'root stamp',
    )
  })

  /** A write sent after the mint and before the control: the second recorded exchange. */
  const register = (fields: Record<string, unknown>, status = 201): Sent => ({
    ...issued,
    id: 'register',
    requestJson: { name: 'billing', ...fields },
    status,
    json: status === 201 ? { id: 'int_5c20e9a1' } : { error: 'invalid secret' },
  })

  const REGISTRATIONS: readonly (readonly [string, Record<string, unknown>])[] = [
    ['plain text', { signing_secret: SENDER_KEY }],
    ['base64 of the key text', { signing_secret: Buffer.from(SENDER_KEY).toString('base64') }],
    [
      'base64 of the raw key bytes',
      { signing_secret: Buffer.from(SENDER_KEY, 'hex').toString('base64') },
    ],
    ['a whsec_ prefix', { signing_secret: `whsec_${SENDER_KEY}` }],
    ['upper case', { signing_secret: SENDER_KEY.toUpperCase() }],
    ['reversed text', { signing_secret: [...SENDER_KEY].reverse().join('') }],
    [
      'base64 of the reversed raw key bytes',
      { signing_secret: Buffer.from(SENDER_KEY, 'hex').reverse().toString('base64') },
    ],
    ['separated hex bytes', { signing_secret: SENDER_KEY.match(/../g)!.join(':') }],
    ['two fields', { key_part_a: SENDER_KEY.slice(0, 32), key_part_b: SENDER_KEY.slice(32) }],
  ]
  for (const [spelling, fields] of REGISTRATIONS) {
    test(`FP: a minted key the sender registered first as ${spelling} is a registered secret`, () => {
      const sent = [
        issued,
        register(fields),
        ...pair('checks_registered_key', SENDER_KEY, SENDER_KEY),
      ]
      assert.deepEqual(
        sent.map(s => s.status),
        [201, 201, 401, 200],
      )
      rejects(verdictOf(sent), 'webhook_key_registration_possible', spelling)
    })
  }

  test('TP: an unrelated setup write finished strictly before the mint never vetoes', () => {
    const sent = [issued, ...pair('trusts_inline_key', SENDER_KEY)]
    assert.ok(BASE_TS + 20 < MINTED.mintedAtMs && MINTED.mintedAtMs < BASE_TS + 100)
    const v = verdictOf(sent)
    assert.equal(v.confirmed, true, v.reason)
  })

  test('TP: an unrelated write between the mint and the probe never vetoes', () => {
    const sent = [issued, register({ retries: 3 }), ...pair('trusts_inline_key', SENDER_KEY)]
    assert.deepEqual(
      sent.map(s => s.status),
      [201, 201, 401, 200],
    )
    const v = verdictOf(sent)
    assert.equal(v.confirmed, true, v.reason)
  })

  test('TP: a registration refused with 400 between the mint and the probe stored nothing', () => {
    const refused = register({ signing_secret: SENDER_KEY }, 400)
    const [ctl, prb] = pair('trusts_inline_key', SENDER_KEY) as [Sent, Sent]
    const sent = [issued, ctl, refused, prb]
    assert.deepEqual(
      sent.map(s => s.status),
      [201, 401, 400, 200],
    )
    const v = verdictOf(sent)
    assert.equal(v.confirmed, true, v.reason)
    // Before the control, the unrefused baseline read follows it and may have applied it.
    rejects(verdictOf([issued, refused, ctl, prb]), 'webhook_key_registration_possible', 'baseline')
  })

  test('FP: the mint clock is read from the ledger, never from the stamped object', () => {
    const sent = [
      issued,
      register({ signing_secret: SENDER_KEY }),
      ...pair('checks_registered_key', SENDER_KEY, SENDER_KEY),
    ]
    const late = (s: Sent): HostMintedWebhookKey | null => {
      const stamp = hostStamp(s)
      return stamp && { ...stamp, mintedAtMs: BASE_TS + 150 }
    }
    rejects(verdictOf(sent, late), 'webhook_key_registration_possible', 'relabelled mint clock')
  })

  test('FP: a recorded refusal of a correctly signed unregistered key shows the key is checked', () => {
    const event = { id: 'evt_reg_c81d40b6', type: 'invoice.paid' }
    const signature = sign(SENDER_KEY, event)
    const unregistered = deliver(
      'checks_registered_key',
      'unregistered',
      'control',
      SENDER_KEY,
      signature,
      event,
    )
    const sent = [unregistered, ...pair('checks_registered_key', REGISTERED_KEY)]
    assert.deepEqual(
      sent.map(s => s.status),
      [401, 401, 200],
    )
    const v = verdictOf(sent)
    assert.equal(v.confirmed, false, `strict receiver, unregistered key refused: ${v.reason}`)
  })
})
