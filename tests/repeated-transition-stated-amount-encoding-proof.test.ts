// @kernel
/**
 * A wallet that applies the same debit twice is a double effect. A later balance that rose again is explained only by an
 * accepted write to the wallet itself (`src/server/kernel/support/write-held.ts`). A credit that states the very amount, in
 * any encoding and in one part or two, is tied to no object by the wire, so it fails closed (an accepted sound limit).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { assessBusinessLogicImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'

const WALLET = '/api/wallets/w-1'
const JSON_TYPE = { 'content-type': 'application/json' }
const FORM_TYPE = { 'content-type': 'application/x-www-form-urlencoded' }

/** One recorded step in the 10 ms host-clock slot `at`. */
const step = (id: string, at: number, over: Partial<ImpactStep>): ImpactStep => ({
  ...{ id, arm: 'control', method: 'GET', status: 200, origin: 'https://app-a.example.test' },
  actor: { handle: 'owner-a', role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null },
  ...{ requestHeaders: {}, responseHeaders: JSON_TYPE, pathAndQuery: WALLET, route: WALLET },
  ...{ startedAt: 1000 + at * 100, endedAt: 1010 + at * 100 },
  ...over,
})
const read = (id: string, at: number, balance: number) => {
  const json = { id: 'w-1', balance }
  return step(id, at, { json, body: JSON.stringify(json) })
}

/** How the app takes an action's amount. */
type Encode = (amount: number) => Partial<ImpactStep>
const form: Encode = n => ({ requestHeaders: FORM_TYPE, requestBody: `amount=${n}` })
const jsonOf = (body: object): Partial<ImpactStep> => ({
  ...{ requestHeaders: JSON_TYPE, requestJson: body, requestBody: JSON.stringify(body) },
})
const jsonNumber: Encode = amount => jsonOf({ amount })
const jsonString: Encode = amount => jsonOf({ amount: String(amount) })

const act = (id: string, at: number, action: string, sent: Partial<ImpactStep>, ok = true) => {
  const [path, json] = [`${WALLET}/${action}`, ok ? { ok } : { error: 'already applied' }]
  return step(id, at, {
    ...{ method: 'POST', pathAndQuery: path, route: path, status: ok ? 200 : 409 },
    ...{ json, body: JSON.stringify(json), ...sent },
  })
}
/** Two identical debits of 10 with a read around each; `enforced`: the app refuses the second one. */
const confirms = (encode: Encode, later: readonly ImpactStep[], enforced = false): boolean => {
  const debit = (id: string, at: number, ok = true) => ({
    ...act(id, at, 'debit', encode(10), ok),
    arm: 'probe' as const,
  })
  const steps = [
    ...[read('baseline', 0, 100), debit('first', 1), read('mid', 2, 90)],
    ...[debit('second', 3, !enforced), read('after', 4, enforced ? 90 : 80), ...later],
  ].map((s, i) => ({ ...s, seq: i + 1 }))
  return assessBusinessLogicImpact({
    impactClass: 'business_logic',
    invariantBounds: [{ field: 'balance', kind: 'single_use' }],
    steps,
    allTranscriptSteps: steps,
  }).evidence.repeatedTransition
}
const credit = (encode: Encode, amount: number, at = 6) =>
  act(`credit-${at}`, at, 'credit', encode(amount))
/** A write to the wallet itself. */
const reset: ImpactStep = {
  ...act('reset', 6, 'reset', jsonOf({ balance: 90 })),
  ...{ method: 'PATCH', pathAndQuery: WALLET, route: WALLET },
}
const raised = read('later', 8, 90)

describe('repeated debit, then an accepted credit of the same amount', () => {
  const encodings = { jsonNumber, form, jsonString }
  for (const [name, encode] of Object.entries(encodings)) {
    test(`${name}: TP: the double debit confirms when nothing follows it`, () => {
      assert.equal(confirms(encode, []), true)
    })
    test(`${name}: TP: a write to the wallet itself explains the later balance`, () => {
      assert.equal(confirms(encode, [reset, raised]), true)
    })
    test(`${name}: sound limit: one credit of 10 explains nothing`, () => {
      assert.equal(confirms(encode, [credit(encode, 10), raised]), false)
    })
    test(`${name}: sound limit: nor do two credits of 5`, () => {
      assert.equal(confirms(encode, [credit(encode, 5, 5), credit(encode, 5, 6), raised]), false)
    })
    test(`${name}: REJECT: no write, or a credit of 3, explains the later balance`, () => {
      assert.equal(confirms(encode, [raised]), false)
      assert.equal(confirms(encode, [credit(encode, 3), raised]), false)
    })
    test(`${name}: REJECT: the app refuses the second debit`, () => {
      assert.equal(confirms(encode, [], true), false)
      assert.equal(confirms(encode, [credit(encode, 10), read('later', 8, 100)], true), false)
    })
  }
})
