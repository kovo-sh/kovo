// @kernel
/**
 * recall-7ada15c414: a value the probe adds is the prober's own when another exchange sent it first. An exchange outside
 * the round counted whenever it was sent, so trying the crossing value on a second route after the probe refused the proof.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  control,
  JSON_TYPE,
  judge,
  NOTE,
  ownerRead,
  probe,
  seat,
  seed,
  verifyClocked,
  type ClockedHop,
  type Hop,
  type Over,
} from './helpers/auth-bypass-round.ts'

const KEY = 'k-4f81c2d9e7ab'
const keyed = probe({ requestHeaders: {}, pathAndQuery: `${NOTE}?key=${KEY}` })
const round = [seed(), ownerRead(), control(), keyed]
const signUp: Hop = {
  ...{ exchangeId: 'sign_up', method: 'POST', pathAndQuery: '/fixture-a/sign-up', status: 201 },
  ...{ requestHeaders: JSON_TYPE, requestBody: JSON.stringify({ key: KEY }) },
}
const otherRoute: Hop = { exchangeId: 'other_route', pathAndQuery: `/fixture-a/reports?key=${KEY}` }
const OWN = 'auth_bypass_own_credential'

describe('own credential: only an exchange that may precede the probe explains its value', () => {
  /** The round spans `[11, 45]`: the control is sent at 31, the probe spans `[41, 45]`. */
  const beside = (hop: Hop, at: Over): string =>
    judge(round, { priorRun: [{ ...seat(hop, 0), ...at }] })
  test('TP: the value sent on another route after the probe was answered', () => {
    assert.equal(beside(otherRoute, { seq: 50, sentOrder: 51, doneOrder: 55 }), 'confirmed')
  })
  test('FP: a sign-up that carried the value before the probe', () => {
    assert.equal(beside(signUp, { seq: 5, sentOrder: 1, doneOrder: 5 }), OWN)
    assert.equal(beside(otherRoute, { seq: 5, sentOrder: 1, doneOrder: 5 }), OWN)
  })
  test('FP: one in flight with the probe, or without a host stamp, has no proven order', () => {
    assert.equal(beside(otherRoute, { seq: 50, sentOrder: 43, doneOrder: 55 }), OWN)
    assert.equal(beside(otherRoute, { seq: 50, sentOrder: null, doneOrder: null }), OWN)
  })
})

describe('own credential on a receipt: an uncited entry keeps its host order against the arms', () => {
  const clocked = (hop: Hop, span: readonly [number, number]): ClockedHop => ({ ...hop, span })
  const cited = [
    clocked(seed(), [11, 12]),
    clocked(ownerRead(), [13, 14]),
    clocked(control(), [20, 25]),
    clocked(keyed, [30, 35]),
  ]
  const verify = (hop: Hop, span: readonly [number, number]): string =>
    verifyClocked([...cited, { ...hop, span, cited: false }])
  test('TP: a later uncited replay on another route', () => {
    assert.equal(verify(otherRoute, [40, 45]), 'confirmed')
  })
  test('FP: an earlier or overlapping uncited use of the value', () => {
    assert.equal(verify(signUp, [1, 2]), OWN)
    assert.equal(verify(otherRoute, [33, 45]), OWN)
  })
})
