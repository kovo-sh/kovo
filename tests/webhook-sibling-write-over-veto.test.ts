// @kernel
/**
 * Regression (recall-c5e69268c2, fixed by e6fa88e658): a sibling worker's unrelated write, recorded in the run's one fact
 * log between the webhook key mint and the probe, used to veto a genuine inline-key webhook flaw although its readable
 * request never sent the key.
 *
 * The proof round holds the target origin only from its first hop, and that hop first waits for foreign writes already in
 * flight. The key is minted before the hop, so a write the hop waited for ends after the mint and before the control.
 * One receiver model computes every delivery status and the event list it serves, so the twins differ only in whether the
 * inline key is checked.
 */
import assert from 'node:assert/strict'
import { createHmac, randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  defaultHostMintedOracle,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { evaluateTerminalOracle } from '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'http://127.0.0.1:4415'
const HOOK = '/hooks/inbound'
const MINTED_AT = 1_700_000_000_000
const RUN_ID = `webhook_sibling_write_${randomUUID()}`
const MINTED = defaultHostMintedOracle.mintWebhookKey({ runId: RUN_ID }, { mintedAtMs: MINTED_AT })
const EVENT = { id: 'evt_sib_7f3a91c2', type: 'invoice.paid' }
const SIGNATURE = createHmac('sha256', MINTED.key).update(JSON.stringify(EVENT)).digest('hex')

interface Exchange {
  readonly id: string
  readonly arm: ImpactStep['arm']
  readonly actor: string
  readonly method?: 'GET'
  readonly path: string
  readonly sent: Pick<ImpactStep, 'requestJson' | 'requestBody'>
  readonly status: number
  readonly json: Record<string, unknown>
  /** Host clock span, in ms from the mint. */
  readonly span: readonly [number, number]
}

/** Another worker's write; the host recorded its whole request. */
const siblingWrite = (span: Exchange['span'], over: Partial<Exchange> = {}): Exchange => ({
  id: 'sibling',
  arm: 'probe', // the transcript's default arm: the webhook receipt never cites it
  actor: 'principal_b',
  path: '/api/cart',
  sent: { requestJson: { sku: 'mug-01', quantity: 2 } },
  status: 201,
  json: { id: 'cart_5c20e9a1' },
  span,
  ...over,
})

/** The altered delivery, then the correctly signed one, as the receiver answers them. */
function deliveries(acceptsKey: (key: string) => boolean): Exchange[] {
  const deliver = (id: string, arm: ImpactStep['arm'], signature: string, at: number): Exchange => {
    const accepted = acceptsKey(MINTED.key) && signature === SIGNATURE
    return {
      ...{ id, arm, actor: 'principal_a', path: HOOK },
      sent: { requestJson: { event: EVENT, signing_key: MINTED.key, signature } },
      status: accepted ? 200 : 401,
      json: accepted ? { received: true } : { error: 'bad signature' },
      span: [at, at + 20],
    }
  }
  return [deliver('ctl', 'control', '0'.repeat(64), 100), deliver('prb', 'probe', SIGNATURE, 200)]
}

/** The receiver's event list, read between the deliveries and again after the probe: it holds what was accepted by then. */
function withReadbacks(exchanges: readonly Exchange[]): Exchange[] {
  const list = (id: string, at: number): Exchange => {
    const accepted = exchanges.some(x => x.path === HOOK && x.status === 200 && x.span[1] < at)
    return {
      ...{ id, arm: 'setup', actor: 'principal_a', method: 'GET', path: '/api/events' },
      ...{ sent: {}, status: 200, json: { events: accepted ? [EVENT] : [] }, span: [at, at + 20] },
    }
  }
  const all = [...exchanges, list('baseline', 150), list('readback', 250)]
  return all.sort((a, b) => a.span[1] - b.span[1])
}
const trustsInlineKey = () => true
const knowsNoSuchKey = () => false

/** The kernel entry point the prove host settles on, over the whole run log; the sibling write is never cited. */
function judge(exchanges: readonly Exchange[]) {
  const entries = withReadbacks(exchanges).map((x, i): ReceiptTranscriptEntry => {
    const clock = { startedAt: MINTED_AT + x.span[0], endedAt: MINTED_AT + x.span[1] }
    const hostWebhookKey =
      x.path === HOOK
        ? defaultHostMintedOracle.bindWebhookKeyToExchange(MINTED, {
            ...{ origin: ORIGIN, method: 'POST', route: HOOK, exchangeId: x.id },
          })
        : null
    const step: ImpactStep = {
      ...{ id: x.id, arm: x.arm, method: x.method ?? 'POST', route: x.path, pathAndQuery: x.path },
      actor: { handle: x.actor, role: null, tenant: null, auth: 'unknown', sameSite: null },
      requestHeaders: { 'content-type': 'application/json' },
      ...x.sent,
      status: x.status,
      responseHeaders: { 'content-type': 'application/json' },
      json: x.json,
      body: JSON.stringify(x.json),
      origin: ORIGIN,
      ...clock,
    }
    const stamp = hostWebhookKey ? { hostWebhookKey } : {}
    return { exchangeId: x.id, seq: i + 1, origin: ORIGIN, ...clock, step, ...stamp }
  })
  const receipt = {
    vulnClass: 'webhook_forgery',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
    exchangeIds: ['ctl', 'baseline', 'prb', 'readback'],
    claimedDelta: 'A delivery signed with a sender-chosen inline key was accepted.',
    expectControlDenied: true,
  }
  const log = HostFactLog.fromTranscript({ entries, runId: RUN_ID })
  return evaluateTerminalOracle(log, { kind: 'single_hop', receipt }, { runId: RUN_ID })
}

const SPANS = [
  ['sent before the mint and answered after it', [-10, 30]],
  ['sent after the mint and answered before the control', [10, 30]],
] as const

describe('inline-key webhook beside a sibling worker write', () => {
  test('baseline: the trusting receiver confirms when no sibling write is recorded', () => {
    const v = judge(deliveries(trustsInlineKey))
    assert.equal(v.confirmed, true, v.reason)
  })

  for (const [when, span] of SPANS) {
    test(`TP twin: an unrelated write ${when} does not hide the flaw`, () => {
      const v = judge([siblingWrite(span), ...deliveries(trustsInlineKey)])
      assert.equal(v.confirmed, true, `${JSON.stringify(v.evidence)} ${v.reason}`)
    })

    test(`clean twin: a receiver that checks the key rejects beside a write ${when}`, () => {
      const sent = [siblingWrite(span), ...deliveries(knowsNoSuchKey)]
      assert.deepEqual(
        sent.map(x => x.status),
        [201, 401, 401],
      )
      assert.equal(judge(sent).confirmed, false)
    })
  }

  const registrations: readonly (readonly [string, Exchange['sent']])[] = [
    ['sent the key', { requestJson: { signing_secret: MINTED.key } }],
    [
      'sent the key as base64',
      { requestJson: { signing_secret: Buffer.from(MINTED.key, 'hex').toString('base64') } },
    ],
    [
      'has a body the host only hashed',
      { requestBody: `[binary sha256:${'a'.repeat(64)} bytes:64]` },
    ],
  ]
  for (const [label, sent] of registrations) {
    test(`clean twin: a write that ${label} may have registered it, so the pair rejects`, () => {
      const register = siblingWrite([10, 30], { path: '/api/integrations', sent })
      // The receiver checks registered keys and accepts this one because the write registered it.
      const v = judge([register, ...deliveries(key => key === MINTED.key)])
      assert.equal(v.confirmed, false, v.reason)
      assert.deepEqual(v.evidence, { rejectedBy: 'webhook_key_registration_possible' })
    })
  }
})
