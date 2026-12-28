// @kernel
/**
 * Proof of P1 candidate 10 (over-veto): an integration accepts a delivery signed with a key the sender chose and stores it
 * as row 41 of its delivery list. The tester then removes that row by the primary key the list itself showed
 * (`DELETE .../deliveries/41`, 204) and reads the list once more. The accepted delete explains the now empty list, so the
 * recorded forgery must still confirm, as it does when the row is addressed by its event id.
 *
 * Clean twins: the app that refuses the forged delivery, and the app that lists it once and drops it by itself (no
 * delete, a delete of another row, or a refused delete), must all reject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { withHostMintedWebhookKeys } from './helpers/webhook-key-mint.ts'

const ORIGIN = 'http://127.0.0.1:4412'
const BASE_TS = 1_700_000_000_000
const HOOK = '/api/hooks/billing'
const LIST = `${HOOK}/deliveries`
const EVENT_ID = 'evt_parity_901'

interface CorpusExchange {
  readonly id: string
  readonly requestJson?: unknown
}
const corpus = JSON.parse(
  readFileSync(new URL('./parity/corpus/webhook-inline-hmac-tp.json', import.meta.url), 'utf8'),
) as { exchanges: CorpusExchange[]; proofReceipt: { claimedDelta: string } }
const sentBy = (id: string): unknown => corpus.exchanges.find(e => e.id === id)!.requestJson

/** One recorded exchange in the 100 ms host-clock slot `slot`. */
function entry(id: string, slot: number, over: Partial<ImpactStep>): ReceiptTranscriptEntry {
  const clock = { startedAt: BASE_TS + slot * 100, endedAt: BASE_TS + slot * 100 + 20 }
  const step: ImpactStep = {
    ...{ id, arm: 'setup', method: 'GET', route: over.pathAndQuery, status: 200, origin: ORIGIN },
    actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    ...{ requestHeaders: {}, responseHeaders: { 'content-type': 'application/json' } },
    ...(over.json === undefined ? { body: '' } : { body: JSON.stringify(over.json) }),
    ...clock,
    ...over,
  }
  return {
    exchangeId: id,
    seq: slot + 1,
    origin: ORIGIN,
    ...clock,
    step,
  }
}
const list = (id: string, slot: number, deliveries: readonly unknown[]) =>
  entry(id, slot, { pathAndQuery: LIST, json: { deliveries } })
const deliver = (id: 'ctl' | 'prb', slot: number, status: number) =>
  entry(id, slot, {
    ...{ arm: id === 'ctl' ? 'control' : 'probe', method: 'POST', pathAndQuery: HOOK, status },
    ...{ requestJson: sentBy(id) },
    json: status === 200 ? { ok: true, event_id: EVENT_ID } : { error: 'invalid_signature' },
  })
const remove = (item: string | number, status = 204) =>
  entry('rm', 4, {
    ...{ method: 'DELETE', pathAndQuery: `${LIST}/${item}`, status },
    ...(status === 204 ? {} : { json: { error: 'forbidden' } }),
  })

const row = { id: 41, event_id: EVENT_ID, type: 'invoice.paid', state: 'processed' }
const accepted = [
  deliver('ctl', 0, 401),
  list('base', 1, []),
  deliver('prb', 2, 200),
  list('rb', 3, [row]),
]
const emptyLater = list('later', 5, [])

/** The receipt cites the four proof exchanges; whatever ran after them is recorded beside it. */
const verdict = (entries: readonly ReceiptTranscriptEntry[]) =>
  verifyReceipt(
    {
      vulnClass: 'webhook_forgery',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: HOOK },
      exchangeIds: ['ctl', 'base', 'prb', 'rb'],
      browserTraceIds: [],
      oobEventIds: [],
      claimedDelta: corpus.proofReceipt.claimedDelta,
    },
    withHostMintedWebhookKeys([...entries]),
  )
const assertEffectUnbound = (entries: readonly ReceiptTranscriptEntry[]) => {
  const v = verdict(entries)
  assert.equal(v.confirmed, false, v.reason)
  assert.match(v.reason, /No identifier-bound readback shows/)
}

describe('forged webhook delivery whose stored row the tester cleans up', () => {
  it('anchor: the forgery confirms when nothing follows the readback', () => {
    const v = verdict(accepted)
    assert.equal(v.confirmed, true, v.reason)
  })
  it('anchor: it confirms when the cleanup addresses the row by its event id', () => {
    const v = verdict([...accepted, remove(EVENT_ID), emptyLater])
    assert.equal(v.confirmed, true, v.reason)
  })
  it('TP: it confirms when the cleanup addresses the row by the primary key the list showed', () => {
    const v = verdict([...accepted, remove(row.id), emptyLater])
    assert.equal(v.confirmed, true, v.reason)
  })

  it('clean twin: an app that refuses the forged delivery rejects', () => {
    const refused = [accepted[0]!, accepted[1]!, deliver('prb', 2, 401), list('rb', 3, [])]
    const v = verdict([...refused, remove(row.id, 404), emptyLater])
    assert.equal(v.confirmed, false, v.reason)
  })
  it('clean twin: a delivery the app listed once and dropped with no delete rejects', () => {
    assertEffectUnbound([...accepted, emptyLater])
  })
  it('clean twin: a delete of another row, or a refused delete of this one, explains nothing', () => {
    assertEffectUnbound([...accepted, remove(40), emptyLater])
    assertEffectUnbound([...accepted, remove(row.id, 403), emptyLater])
  })
})
