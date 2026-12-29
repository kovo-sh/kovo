// @kernel
/**
 * A wallet credits the same single-use coupon twice, and the redeem request states no amount. A later balance that lost any
 * of it is explained only by an accepted write to the wallet itself (`src/server/kernel/support/write-held.ts`). An action
 * beside it that states the very number is tied to no object by the wire, so it fails closed (an accepted sound limit).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { assessBusinessLogicImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'

const WALLET = '/wallets/7'
const JSON_TYPE = { 'content-type': 'application/json' }

/** One recorded step in the 10 ms host-clock slot `at`. */
const step = (id: string, at: number, json: object, over: Partial<ImpactStep>): ImpactStep => ({
  ...{ id, arm: 'control', method: 'GET', status: 200, origin: 'https://app-a.example.test' },
  actor: { handle: 'owner-a', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null },
  ...{ requestHeaders: {}, responseHeaders: JSON_TYPE, pathAndQuery: WALLET, route: WALLET },
  ...{ startedAt: 1000 + at * 100, endedAt: 1010 + at * 100 },
  ...{ json, body: JSON.stringify(json) },
  ...over,
})
const read = (id: string, at: number, balance: number) => step(id, at, { id: '7', balance }, {})

const act = (id: string, at: number, action: string, sent: object | null, ok = true) => {
  const path = `${WALLET}/${action}`
  return step(id, at, ok ? { ok } : { error: 'already applied' }, {
    ...{ method: 'POST', pathAndQuery: path, route: path, status: ok ? 200 : 409 },
    ...(sent === null
      ? { requestBody: '' }
      : { requestHeaders: JSON_TYPE, requestJson: sent, requestBody: JSON.stringify(sent) }),
  })
}

/** An action that credits 50 and states no amount in its request. */
interface Grant {
  readonly action: string
  readonly sent: object | null
}
/** The same grant twice with a read around each; `enforced`: the app refuses the second one. */
const confirms = (grant: Grant, later: readonly ImpactStep[], enforced = false): boolean => {
  const send = (id: string, at: number, ok = true) => ({
    ...act(id, at, grant.action, grant.sent, ok),
    arm: 'probe' as const,
  })
  const steps = [
    ...[read('baseline', 0, 0), send('first', 1), read('mid', 2, 50)],
    ...[send('second', 3, !enforced), read('after', 4, enforced ? 50 : 100), ...later],
  ].map((s, i) => ({ ...s, seq: i + 1 }))
  return assessBusinessLogicImpact({
    impactClass: 'business_logic',
    invariantBounds: [{ field: 'balance', kind: 'single_use' }],
    steps,
    allTranscriptSteps: steps,
  }).evidence.repeatedTransition
}
const debit = (amount: number) => act('debit', 6, 'debit', { amount })
const reset = (balance: number): ImpactStep => ({
  ...act('reset', 6, 'reset', { balance }),
  ...{ method: 'PATCH', pathAndQuery: WALLET, route: WALLET },
})
const later = (balance: number) => read('later', 8, balance)

const GRANTS: Readonly<Record<string, Grant>> = {
  'coupon code': { action: 'redeem', sent: { code: 'WELCOME' } },
  'empty body': { action: 'claim-bonus', sent: null },
}

for (const [name, grant] of Object.entries(GRANTS)) {
  describe(`repeated single-use credit whose request states no amount (${name})`, () => {
    test('TP: the double credit confirms when nothing follows it', () => {
      assert.equal(confirms(grant, []), true)
    })
    test('TP: the double credit confirms when a write to the wallet itself explains the later balance', () => {
      assert.equal(confirms(grant, [reset(70), later(70)]), true)
    })
    test('sound limit: a debit of 30 explains no later balance of 70', () => {
      assert.equal(confirms(grant, [debit(30), later(70)]), false)
    })
    test('REJECT: the app refuses the second credit, with or without a later debit', () => {
      assert.equal(confirms(grant, [], true), false)
      assert.equal(confirms(grant, [debit(50), later(0)], true), false)
    })
    test('REJECT: the app reverses the second credit itself', () => {
      assert.equal(confirms(grant, [later(50)]), false)
      assert.equal(confirms(grant, [debit(30), later(20)]), false)
    })
    test('REJECT: the app voids both credits beside an action that states their total', () => {
      const setting = act('settings', 6, 'settings', { dailyLimit: 100 })
      assert.equal(confirms(grant, [setting, later(0)]), false)
      assert.equal(confirms(grant, [debit(100), later(0)]), false)
    })
  })
}
