// @kernel @fixes c60-d506055caf
/**
 * A clean receiver keeps a delivery log that lists the deliveries it refused, with their id and type. The
 * altered-signature control is refused and logged; the delivery under an unknown key is acknowledged, dropped and logged.
 * With its only baseline read before the control, the id was absent before and is served after, so `webhook_forgery`
 * confirmed. The baseline must therefore run after every other recorded delivery to the hook and before the probe:
 * `control < baseline < probe < readback`. Every identical read before the probe can still veto, cited or not.
 */
import assert from 'node:assert/strict'
import { createHash, createHmac } from 'node:crypto'
import { describe, test } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const HOOK = '/hooks/inbound'
const LIST = '/api/webhook-log'
const BASE_TS = 1_700_000_000_000
const EVENT = { id: 'evt_un_5b20d9e4', type: 'invoice.paid' }
const KEY = createHash('sha256').update('minted key').digest('hex')

/** One exchange, sent and done at these host offsets (ms). */
type Span = readonly [sent: number, done: number]
interface Timed {
  readonly span: Span
  readonly step: ImpactStep
}

const timed = (id: string, span: Span, over: Partial<ImpactStep>): Timed => ({
  span,
  step: {
    ...{ id, arm: 'setup', method: 'POST', route: HOOK, pathAndQuery: HOOK, origin: ORIGIN },
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    ...{ status: 200, requestHeaders: {} },
    responseHeaders: { 'content-type': 'application/json' },
    ...over,
  },
})
const answer = (json: ImpactStep['json']): Partial<ImpactStep> => ({
  json,
  body: JSON.stringify(json),
})
const signed = (signature: string) => ({
  requestJson: { event: EVENT, signing_key: KEY, signature },
})
const control = (id: string, span: Span): Timed =>
  timed(id, span, {
    ...{ arm: 'control', status: 401, ...signed('0'.repeat(64)) },
    ...answer({ error: 'bad signature' }),
  })
const probe = (span: Span, processed = true): Timed =>
  timed('probe', span, {
    arm: 'probe',
    ...signed(createHmac('sha256', KEY).update(JSON.stringify(EVENT)).digest('hex')),
    ...answer({ received: true, processed }),
  })
const read = (id: string, span: Span, served: Partial<ImpactStep>): Timed =>
  timed(id, span, {
    ...{ method: 'GET', route: LIST, pathAndQuery: LIST, requestBody: '' },
    ...served,
  })
const row = (status: string) => ({ id: EVENT.id, type: EVENT.type, status })
const listed = (...rows: ReturnType<typeof row>[]) => answer({ deliveries: rows })
const EMPTY = listed()
/** JSON that repeats a key: the host reads no single value, so the step carries no `json`. */
const UNREAD: Partial<ImpactStep> = { body: '{"deliveries":[],"deliveries":[]}' }
const HTML: Partial<ImpactStep> = {
  body: '<p>no deliveries</p>',
  responseHeaders: { 'content-type': 'text/html' },
}

/** The verdict over the recorded exchanges in completion order; `uncited` ones are recorded but not in the receipt. */
function judge(exchanges: readonly Timed[], uncited: readonly string[] = []) {
  const entries = exchanges
    .toSorted((a, b) => a.span[1] - b.span[1])
    .map(({ span, step }, i): ReceiptTranscriptEntry => {
      const clock = { startedAt: BASE_TS + span[0], endedAt: BASE_TS + span[1] }
      const entry = { exchangeId: step.id, seq: i + 1, origin: ORIGIN }
      return { ...entry, ...clock, step: { ...step, ...clock } }
    })
  const receipt = {
    vulnClass: 'webhook_forgery' as const,
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
    exchangeIds: entries.map(e => e.exchangeId).filter(id => !uncited.includes(id)),
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta: 'A delivery signed with a sender-chosen inline key was accepted.',
  }
  return verifyReceipt(receipt, withHostMintedWebhookKeys(entries))
}
function rejects(label: string, exchanges: readonly Timed[], uncited?: readonly string[]): void {
  const v = judge(exchanges, uncited)
  assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  assert.deepEqual(v.evidence, { rejectedBy: 'webhook_effect_unbound' }, label)
}
function confirms(label: string, exchanges: readonly Timed[], uncited?: readonly string[]): void {
  const v = judge(exchanges, uncited)
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
}

const CTL = control('control', [100, 150])
const PROBE = probe([300, 350])
/** What a receiver that stored the delivery serves after the probe. */
const STORED = read('after', [400, 450], listed(row('processed')))
const between = (served: Partial<ImpactStep>): Timed => read('between', [200, 250], served)
const before = (served: Partial<ImpactStep>): Timed => read('before', [0, 50], served)

describe('the baseline of a webhook readback runs between the refused control and the probe', () => {
  test('TP twin: a baseline between the deliveries lacks the id and the stored event is read back', () => {
    confirms('between', [CTL, between(EMPTY), PROBE, STORED])
    confirms('and before the control too', [before(EMPTY), CTL, between(EMPTY), PROBE, STORED])
  })

  test('FP (a): the only baseline came before the refused control, which the log lists too', () => {
    const logged = read('after', [400, 450], listed(row('bad signature'), row('unknown key')))
    const dropped = probe([300, 350], false)
    rejects('before', [before(EMPTY), CTL, dropped, logged])
    // The same receiver read between the deliveries shows the logged control.
    rejects('logged', [CTL, between(listed(row('bad signature'))), dropped, logged])
  })

  test('FP (b): a baseline that straddles the control may have been served before the refusal was logged', () => {
    rejects('straddling', [CTL, read('straddle', [120, 250], EMPTY), PROBE, STORED])
    rejects('ends as the control ends', [CTL, read('tie', [90, 150], EMPTY), PROBE, STORED])
    rejects('starts as the control ends', [CTL, read('tie', [150, 250], EMPTY), PROBE, STORED])
    rejects('ends as the probe starts', [CTL, read('tie', [200, 300], EMPTY), PROBE, STORED])
  })

  test('FP (c): an early readable baseline never stands in for an unusable one after the control', () => {
    for (const [label, served] of Object.entries({
      unread: UNREAD,
      'not JSON': HTML,
      populated: listed(row('bad signature')),
    }))
      rejects(label, [before(EMPTY), CTL, between(served), PROBE, STORED])
  })

  test('FP (d): a read before or across the control that may have served the id still vetoes', () => {
    for (const [label, served] of Object.entries({ unread: UNREAD, serving: listed(row('new')) }))
      for (const early of [before(served), read('before', [90, 160], served)])
        for (const uncited of [[], ['before']])
          rejects(
            `${label} ${early.span} ${uncited}`,
            [early, CTL, between(EMPTY), PROBE, STORED],
            uncited,
          )
  })

  test('FP (e): another delivery between the baseline and the probe may have written the log', () => {
    const later = (span: Span) => [
      CTL,
      read('between', [160, 200], EMPTY),
      control('control2', span),
      PROBE,
      STORED,
    ]
    for (const uncited of [[], ['control2']]) {
      rejects('between', later([220, 270]), uncited)
      rejects('across the baseline', later([155, 180]), uncited)
    }
    confirms('TP twin: both controls came first', [
      CTL,
      control('control2', [155, 180]),
      between(EMPTY),
      PROBE,
      STORED,
    ])
    confirms('TP twin: the other delivery followed the probe', [
      CTL,
      between(EMPTY),
      PROBE,
      control('control2', [360, 380]),
      STORED,
    ])
  })

  test('an uncited baseline shows no absence', () => {
    rejects('uncited', [CTL, between(EMPTY), PROBE, STORED], ['between'])
  })
})
