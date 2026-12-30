/**
 * Which parameter a confirmed two-round proof tested (Rung 1, hermetic, `$0`): the decisive probe is compared only with the
 * controls of its own round and universe, over the real host fact log, dispatch ledger and surface ledger.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { EgressUniverse } from '../src/server/core/ids/exchange-universe.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { probedInputOf } from '../src/server/engine/coding-swarm/prove-probed-input.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'

const ORIGIN = 'http://app-a.test'
const CANONICAL: EgressUniverse = { kind: 'canonical' }
const fork = (forkId: string): EgressUniverse => ({ kind: 'fork', forkId })
type Fields = Readonly<Record<string, string>>
type Sent = readonly [exchangeId: string, fields: Fields, universe?: EgressUniverse]

function recorded(rounds: readonly (readonly Sent[])[]): HostFactLog {
  const factLog = new HostFactLog()
  for (const [exchangeId, fields, universe = CANONICAL] of rounds.flat()) {
    const sent = originDispatchLedgerOf(factLog).dispatch(ORIGIN, 'POST', universe)
    sent.admitted()
    const fact = factLog.recordExchange({
      ...{ exchangeId, origin: ORIGIN, method: 'POST', pathAndQuery: '/search', status: 200 },
      requestHeaders: { 'content-type': 'application/json' },
      ...{ rawRequestBody: JSON.stringify(fields), actor: 'bob' },
    })
    sent.recorded(fact)
    sent.settle()
  }
  return factLog
}

/** What a confirmed proof whose last exchange is its decisive probe tested; its receipts carry no timeline. */
function testedBy(...rounds: readonly (readonly Sent[])[]) {
  const receiptOf = (round: readonly Sent[] | undefined) =>
    round === undefined ? null : { exchangeIds: round.map(([id]) => id) }
  const outcome: ProofScriptOutcome = {
    ...{ confirmed: true, oracle: 'xss_stored', round: rounds.length === 2 ? 2 : 1 },
    receipt: { round1: receiptOf(rounds[0]), round2: receiptOf(rounds[1]) },
  }
  return probedInputOf(outcome, rounds.at(-1)!.at(-1)![0], recorded(rounds))
}
const params = (...names: string[]) => ({
  kind: 'params',
  params: names.map(name => ({ plane: 'body', name })),
})

describe('the input a confirmed proof tested', () => {
  it('is what its probe changed inside round 2, not the mint that differs between rounds', () => {
    const tested = testedBy(
      [
        ['c1', { a: 'mint1', b: 'benign' }],
        ['p1', { a: 'mint1', b: 'payload' }],
      ],
      [
        ['c2', { a: 'mint2', b: 'benign' }],
        ['p2', { a: 'mint2', b: 'payload' }],
      ],
    )
    assert.deepEqual(tested, params('b'))
  })

  it('keeps every field the round varied when the other round is the nearer request', () => {
    const tested = testedBy(
      [
        ['c1', { a: 'mint1', b: 'benign' }],
        ['p1', { a: 'mint2', b: 'payload' }],
      ],
      [
        ['c2', { a: 'mint3', b: 'benign' }],
        ['p2', { a: 'mint4', b: 'payload' }],
      ],
    )
    assert.deepEqual(tested, params('a', 'b'))
  })

  it('is unattributed when only the other round could tell', () => {
    const tested = testedBy(
      [['p1', { a: 'mint1', b: 'payload' }]],
      [['p2', { a: 'mint2', b: 'payload' }]],
    )
    assert.deepEqual(tested, { kind: 'unattributed' })
  })

  it('is never read off a request another fork of the round answered', () => {
    const probe = { a: 'mint2', b: 'payload' }
    const twin = { a: 'mint1', b: 'payload' }
    const control = { a: 'mint2', b: 'benign' }
    const [f1, f2] = [fork('f-1'), fork('f-2')]
    assert.deepEqual(
      testedBy([
        ['t', twin, f1],
        ['c', control, f2],
        ['p', probe, f2],
      ]),
      params('b'),
    )
    assert.deepEqual(
      testedBy([
        ['t', twin, f1],
        ['p', probe, f2],
      ]),
      { kind: 'unattributed' },
    )
  })

  it('is read off the sole round of a proof round 1 decided', () => {
    const tested = testedBy([
      ['c', { a: 'x', b: 'benign' }],
      ['p', { a: 'x', b: 'payload' }],
    ])
    assert.deepEqual(tested, params('b'))
  })
})
