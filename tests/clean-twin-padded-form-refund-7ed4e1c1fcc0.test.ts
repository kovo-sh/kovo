// @kernel @fixes kernel-r305-qa-recall-5f2ce3-1c2d828ff8d5-p0-53bf5a3076
/**
 * R3-05 closed loop for family DJ: a form names a refund amount only in the text the wire carried. A body whose padding
 * or quotes the record drops asks for no amount, so the gross payment answered to it never confirms `over_refund`.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_DJ_FORM,
  R305_DJ_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-dj-padded-form-refund-7ed4e1c1fcc0.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { requestedRefund } from '../src/server/kernel/support/hydrate-3.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const FP = corpus.find(c => c.id === 'r305-over-refund-padded-form-amount-7ed4e1c1fcc0-fp')!

/** The same round, whose request carried `text`. */
const sending = (c: CorpusCase, text: string): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x =>
    x.requestHeaders?.['content-type'] === 'application/x-www-form-urlencoded'
      ? { ...x, requestJson: text }
      : x,
  ),
})

test('FP: the corpus pin rejects', () => {
  assert.equal(replayCase(FP).confirmed, false)
})
test('TP twin: the same round confirms when the form is sent without padding', () => {
  assert.equal(replayCase(sending(FP, R305_DJ_FORM)).confirmed, true)
})

test('FP: a JSON body names an amount only where the request does not declare another type', () => {
  const pin = corpus.find(c => c.id === 'r305-review-7ed4e1c1fcc0-json-body-declared-form-fp')!
  const typed = (type: string): boolean =>
    replayCase({
      ...pin,
      exchanges: pin.exchanges.map(x =>
        x.id === 'r_a1' ? { ...x, requestHeaders: { 'content-type': type } } : x,
      ),
    }).confirmed
  assert.equal(replayCase(pin).confirmed, false)
  for (const type of ['application/x-www-form-urlencoded; charset=utf-8', 'text/plain'])
    assert.equal(typed(type), false, type)
  for (const type of [
    'application/json',
    'Application/JSON; charset=utf-8',
    'application/vnd.api+json',
  ])
    assert.equal(typed(type), true, type)
})

test('the live fact log names the amount only of a body that is exactly the form', () => {
  const asked = (rawRequestBody: string): number | undefined => {
    const log = new HostFactLog()
    const fact = log.recordExchange({
      exchangeId: 'r_a1',
      method: 'POST',
      origin: 'http://127.0.0.1:4410',
      pathAndQuery: '/v1/orders/1001/refund',
      status: 200,
      requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      rawRequestBody,
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{}',
    })
    return requestedRefund(
      log.toHostSignedTranscript().entries?.find(e => e.exchangeId === fact.exchangeId),
    )
  }
  assert.equal(asked(R305_DJ_FORM), 15_000)
  assert.equal(asked(`reason=late&${R305_DJ_FORM}`), 15_000)
  for (const pad of [' ', '\t', '\n', '\r\n', '\v', '\f', '\u00a0', '\u2028', '\ufeff']) {
    assert.equal(asked(pad + R305_DJ_FORM), undefined, `leading ${JSON.stringify(pad)}`)
    assert.equal(asked(R305_DJ_FORM + pad), undefined, `trailing ${JSON.stringify(pad)}`)
  }
  assert.equal(asked(`"${R305_DJ_FORM}"`), undefined, 'one JSON string')
  assert.equal(asked(` "${R305_DJ_FORM}"`), undefined, 'one padded JSON string')
})

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(p => Object.hasOwn(R305_DJ_VARIANTS, p.name))
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
test('every variant is registered', () => {
  assert.equal(points.length, Object.values(R305_DJ_VARIANTS).flat().length)
})
for (const p of points)
  test(`FP: ${p.name} ${p.variant} applies to the corpus and no mutant confirms`, () => {
    let exact = 0
    for (const c of corpus.filter(c => c.side === 'tp')) {
      const twin = twinOf(p, c)
      if (!twin) continue
      assert.equal(replayCase(twin).confirmed, false, c.id)
      assert.equal(twinOf(p, twin), null, 'never mutates twice')
      if (replayCase(sending(twin, R305_DJ_FORM)).confirmed) exact += 1
    }
    assert.ok(exact > 0, 'only the padding makes a mutant reject')
  })
