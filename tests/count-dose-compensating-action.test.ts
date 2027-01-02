/**
 * @kernel
 * A host-randomized count dose stays proven only while the counter holds. Three refused-to-peers credits move an owner's
 * wallet 10 -> 13; a later owner read of 10 refutes the dose unless an accepted write to the wallet itself lies between.
 * An action that states a number, a debit of the very dose included, is tied to no object by the wire, so it explains
 * nothing (an accepted sound limit). Driven through the sole facade (`createKernel().evaluateCausalProof`) on a real sealed ledger.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofFacadeResult } from '../src/server/kernel/index.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'

const ORIGIN = 'https://app-a.example.test'
const WALLET = '/api/wallets/w-1'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
type Step = readonly [id: string, raw: Raw]

const exchange = (
  who: string,
  method: string,
  pathAndQuery: string,
  status: number,
  body: unknown,
  sent?: unknown,
): Raw => ({
  method,
  pathAndQuery,
  requestHeaders: {
    accept: 'application/json',
    'x-csrf-token': 't-1',
    origin: ORIGIN,
    cookie: `sid=${who}`,
    ...(sent === undefined ? {} : { 'content-type': 'application/json' }),
  },
  ...(sent === undefined ? {} : { requestBody: JSON.stringify(sent) }),
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
})
const act = (who: string, action: string, status: number, amount: number, also = {}): Raw => {
  const body = status === 200 ? { ok: true } : { error: 'no' }
  return exchange(who, 'POST', `${WALLET}/${action}`, status, body, { amount, ...also })
}
const wallet = (balance: number): Raw =>
  exchange('owner', 'GET', WALLET, 200, { id: 'w-1', balance })

/** An outranking member may not credit the wallet; the actor's 3 unit credits answer `creditStatus`. */
const round = (creditStatus: number, after: number, also = {}): readonly Step[] => [
  ['member', act('member', 'credit', 403, 1, also)],
  ['baseline', wallet(10)],
  ['twin', exchange('attacker', 'GET', `${WALLET}/credit`, 403, { error: 'no' })],
  ['probe', act('attacker', 'credit', creditStatus, 1, also)],
  ['dose-2', act('attacker', 'credit', creditStatus, 1, also)],
  ['dose-3', act('attacker', 'credit', creditStatus, 1, also)],
  ['readback', wallet(after)],
]

function settle(steps: readonly Step[]): CausalProofFacadeResult {
  const ledger = withPeerSelfSuccess(
    steps.map(([exchangeId, raw], i) => ({ origin: ORIGIN, ...raw, exchangeId, seq: i + 1 })),
    ['member'],
  )
  return createKernel().evaluateCausalProof({
    family: 'repeated_transition',
    ledger,
    premises: [],
    probe: 'probe',
    control: { kind: 'role_denied', ctrl: 'member', tenancy: 'same_tenant' },
    entitlement: {
      kind: 'outranked_peer_denied',
      victim: 'readback',
      victimTenancy: 'same_tenant',
      peer: { kind: 'bound_denial', ctrl: 'member' },
      peerTenancy: 'same_tenant',
      peerRole: 'outranks_actor',
      actorScopeTwinDenial: 'twin',
    },
    effect: {
      kind: 'count_dose',
      witness: {
        baseline: 'baseline',
        readback: 'readback',
        doses: ['probe', 'dose-2', 'dose-3'],
        otherWrites: [],
        magnitude: { kind: 'host_randomized', dose: 3, lo: 1, hi: 5 },
        counter: ['balance'],
        direction: 'increase',
      },
    },
  })
}
const flawed = round(200, 13)
const reread: Step = ['later', wallet(10)]
const debit = (status: number, amount: number): Step => [
  'debit',
  act('owner', 'debit', status, amount),
]

describe('count_dose: a compensating action on the same counter', () => {
  test('TP: the credited round alone, or one reset by a write to the wallet itself, confirms', () => {
    const reset = exchange('owner', 'PUT', WALLET, 200, { id: 'w-1' }, { balance: 10 })
    for (const later of [[], [['reset', reset] as const, reread]]) {
      const r = settle([...flawed, ...later])
      assert.equal(r.ok, true, JSON.stringify(r))
    }
  })

  test('sound limit: an accepted owner debit of the very dose explains nothing', () => {
    const r = settle([...flawed, debit(200, 3), reread])
    assert.equal(r.ok, false)
    assert.equal(r.rejectCode, 'causal_effect_unwitnessed', JSON.stringify(r))
  })

  test('REJECT: the app refuses the credits, so the balance never moved', () => {
    assert.equal(settle([...round(403, 10), debit(200, 3), reread]).ok, false)
  })

  test('REJECT: no debit, a refused one, or one of another amount explains nothing', () => {
    for (const later of [[], [debit(409, 3)], [debit(200, 2)]]) {
      const r = settle([...flawed, ...later, reread])
      assert.equal(r.ok, false, 'a reverted dose confirmed')
      assert.equal(r.rejectCode, 'causal_effect_unwitnessed', JSON.stringify(r))
    }
  })

  test('REJECT: an accepted setting whose number happens to equal the dose explains nothing', () => {
    for (const sent of [
      { dailyLimit: 3 },
      { alerts: { amount: 3 } },
      { amount: 1, dailyLimit: 3 },
    ]) {
      const settings = exchange('owner', 'POST', `${WALLET}/settings`, 200, { ok: true }, sent)
      const r = settle([...flawed, ['settings', settings], reread])
      assert.equal(r.ok, false, `excused by ${JSON.stringify(sent)}`)
      assert.equal(r.rejectCode, 'causal_effect_unwitnessed', JSON.stringify(r))
    }
  })

  test('sound limit: a debit of the dose in two parts explains nothing', () => {
    const settings = exchange(
      'owner',
      'POST',
      `${WALLET}/settings`,
      200,
      { ok: true },
      { limit: 7 },
    )
    const part = (id: string, amount: number): Step => [id, act('owner', 'debit', 200, amount)]
    const r = settle([...flawed, part('d-1', 1), ['settings', settings], part('d-2', 2), reread])
    assert.equal(r.ok, false)
    assert.equal(r.rejectCode, 'causal_effect_unwitnessed', JSON.stringify(r))
  })

  test('REJECT: credits that state a unit in two fields do not say which one is the amount', () => {
    const settings = exchange('owner', 'POST', `${WALLET}/settings`, 200, { ok: true }, { tier: 3 })
    const r = settle([...round(200, 13, { tier: 1 }), ['settings', settings], reread])
    assert.equal(r.ok, false, 'excused by the tier')
    assert.equal(r.rejectCode, 'causal_effect_unwitnessed', JSON.stringify(r))
  })

  test("REJECT: neither a debit nor an action that states a record's own id explains the change", () => {
    const credits = round(200, 13, { itemId: 1 })
    assert.equal(settle([...credits, debit(200, 3), reread]).ok, false)
    const pin = exchange('owner', 'POST', `${WALLET}/pin`, 200, { ok: true }, { itemId: 3 })
    assert.equal(settle([...credits, ['pin', pin], reread]).ok, false, 'excused by the id')
  })
})
