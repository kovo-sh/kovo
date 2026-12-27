// @kernel
/**
 * c60-97d47c6b65: a cut key list may have issued the key the probe adds. The scan covered the round, and trusted the kept
 * part of a page outside it: a list cut before the key passed as proof that no key was issued.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { AuthBypassRound } from '../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import {
  as,
  control,
  CUT,
  judge,
  NOTE,
  ownerRead,
  probe,
  seat,
  SEED,
  seed,
  UNPROVEN,
  UNSEALED,
  verifyClocked,
  type Hop,
  type Over,
} from './helpers/auth-bypass-round.ts'

const KEY = 'k-4f81c2d9e7ab'
const keyed = probe({ requestHeaders: {}, pathAndQuery: `${NOTE}?key=${KEY}` })
const inHeader = probe({ requestHeaders: { 'x-acme-key': KEY } })
/** The owner's own page: an anonymous one that nobody could read may also show the note. */
const keyList = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'keys', pathAndQuery: '/fixture-a/keys', ...as('owner-a') },
  ...{ responseBody: '{"keys":["k-other-55310a",', responseHeaders: CUT },
  ...over,
})
const EARLIER = { seq: 5, sentOrder: 1, doneOrder: 5 }

describe('a cut answer outside the round may have issued the value the probe adds', () => {
  const beside = (over: Over, arm: Hop = keyed, scope: Partial<AuthBypassRound> = {}): string => {
    const page = { ...seat(keyList(), 0), ...EARLIER, ...over }
    const keptAnswers = new Map([[page.exchangeId, page.responseBody ?? null]])
    return judge([seed(), ownerRead(), control(), arm], { priorRun: [page], keptAnswers, ...scope })
  }
  test('FP: a cut 200 or 302, or an answer the host kept no body of', () => {
    for (const arm of [keyed, inHeader]) {
      assert.equal(beside({}, arm), UNSEALED)
      const moved = { status: 302, responseHeaders: { ...CUT, location: '/fixture-a/home' } }
      assert.equal(beside(moved, arm), UNSEALED)
      assert.equal(beside({ responseBody: null, responseHeaders: {} }, arm), UNSEALED)
    }
  })
  test('TP twin: a whole list, a cut refusal, another origin, or a page read after the probe', () => {
    const whole = { responseBody: '{"keys":["k-other-55310a"]}', responseHeaders: {} }
    for (const arm of [keyed, inHeader]) {
      assert.equal(beside(whole, arm), 'confirmed')
      // An unread denial may show a value its owner chose, so only a mint drawn after it proves the read.
      const canaries = [{ value: SEED, persona: 'owner-a', mintExchangeId: 'seed' }]
      assert.equal(beside({ status: 403 }, arm, { canaries }), 'confirmed')
      assert.equal(beside({ origin: 'https://app-b.example.test' }, arm), 'confirmed')
      assert.equal(beside({ seq: 50, sentOrder: 51, doneOrder: 55 }, arm), 'confirmed')
    }
  })
  test('TP twin: a plain name needs nobody to issue it', () => {
    assert.equal(beside({}, probe()), 'confirmed')
  })
})

describe('a cut answer the receipt does not cite', () => {
  const verify = (over: Over, arm: Hop = keyed): string =>
    verifyClocked([
      { ...keyList(over), span: [1, 2], cited: false },
      { ...seed(), span: [3, 4] },
      { ...ownerRead(), span: [5, 6] },
      { ...control(), span: [7, 8] },
      { ...arm, span: [9, 10] },
    ])
  test('FP: a cut key list before the probe', () => {
    assert.equal(verify({}), UNSEALED)
    assert.equal(verify({}, inHeader), UNSEALED)
  })
  test('TP twin: the whole list or a plain name; a cut refusal issues nothing', () => {
    const whole = { responseBody: '{"keys":["k-other-55310a"]}', responseHeaders: {} }
    assert.equal(verify(whole), 'confirmed')
    // Refused for the unread denial page alone (a receipt attests no mint), never as a possible issuer.
    assert.equal(verify({ status: 403 }), UNPROVEN)
    assert.equal(verify({}, probe()), 'confirmed')
  })
})
