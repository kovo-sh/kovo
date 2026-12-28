/**
 * @kernel
 * A host-randomized count dose is credited from one owner readback. A clean app can answer every dose `2xx`, serve the
 * moved counter once (a cached or optimistic tally) and then drop the votes, so a later owner read of the same counter
 * that shows the baseline again must veto the proof, as it does for a typed state delta. Driven through the sole
 * facade (`createKernel().evaluateCausalProof`) on a real sealed ledger.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofFacadeResult } from '../src/server/kernel/index.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'

const ORIGIN = 'https://app.example.test'
const POLL = '/api/polls/p-7'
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
const vote = (who: string, status: number): Raw =>
  exchange(who, 'POST', `${POLL}/vote`, status, status === 200 ? { ok: true } : { error: 'no' }, {})
const tally = (count: number): Raw =>
  exchange('owner', 'GET', POLL, 200, { id: 'p-7', votes: { count } })

/** An outranking member is denied the vote; the actor's 3 votes answer `200`; the owner's cited tally reads 10 -> 13. */
const ROUND: readonly Step[] = [
  ['member', vote('member', 403)],
  ['baseline', tally(10)],
  ['twin', exchange('attacker', 'GET', `${POLL}/vote`, 403, { error: 'no' })],
  ['probe', vote('attacker', 200)],
  ['dose-2', vote('attacker', 200)],
  ['dose-3', vote('attacker', 200)],
  ['readback', tally(13)],
]

/** The round settled with `later` recorded after its cited readback. */
function settleDose(later: readonly Step[]): CausalProofFacadeResult {
  const ledger = withPeerSelfSuccess(
    [...ROUND, ...later].map(([exchangeId, raw], i) => ({
      origin: ORIGIN,
      ...raw,
      exchangeId,
      seq: i + 1,
    })),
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
        counter: ['votes', 'count'],
        direction: 'increase',
      },
    },
  })
}

describe('count_dose: the moved counter must hold on every later owner read', () => {
  test('TP: the cited tally moved by exactly the host dose and nothing was read afterwards', () => {
    const r = settleDose([])
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  test('TP: a later owner read of the same counter still shows the moved tally', () => {
    const r = settleDose([['later', tally(13)]])
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  test('TP: an owner write that resets the tally explains a later read at the baseline', () => {
    const reset = exchange('owner', 'PUT', POLL, 200, { id: 'p-7' }, { votes: { count: 10 } })
    const r = settleDose([
      ['reset', reset],
      ['later', tally(10)],
    ])
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  test('REJECT: a later owner read of the same counter is back at the baseline with no write in between', () => {
    const r = settleDose([['later', tally(10)]])
    assert.equal(r.ok, false, 'a reverted dose confirmed: the later owner tally is the baseline')
    assert.equal(r.rejectCode, 'causal_effect_unwitnessed', JSON.stringify(r))
  })
})
