/**
 * @kernel
 * pmr-5f2694bbd815 independent review: `settleQueryDifferentialRound` now folds each arm's outcome only once custody,
 * order and the request plane hold and every response is whole. The closest near-miss it must keep rejecting is a
 * custody-clean round whose arms all answer a wire `200` and whose false arms differ from the true arms ONLY by a
 * resolver error envelope (the effect's own response gate reads status alone). The rejecting FP pin is
 * `r305-qdiff-envelope-error-gate-5f2694bbd815-fp`. Synthetic (`app-a`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { settleQueryDifferentialRound } from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import {
  decidingRound,
  sixArmRound,
  withHostCanaries,
  type QueryDiffExchange,
  type QueryDiffInput,
} from './helpers/query-diff-canaries.ts'

const CASE = 'r305-qdiff-envelope-error-gate-5f2694bbd815-fp'
interface PinExchange {
  readonly id: string
  readonly pathAndQuery: string
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly body: string
}
const pin = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly exchanges: readonly PinExchange[]
}

const input = (body: (e: PinExchange) => string) => {
  const ex = Object.fromEntries(
    pin.exchanges.map((e, k): [string, QueryDiffExchange] => [
      e.id,
      {
        exchangeId: e.id,
        seq: k + 1,
        method: 'GET',
        pathAndQuery: e.pathAndQuery,
        status: e.status,
        responseHeaders: e.responseHeaders,
        responseBody: body(e),
      },
    ]),
  )
  return withHostCanaries({
    vulnClass: 'sqli_boolean',
    baseline: ex.b1!,
    pair1: { trueStep: ex.t1!, falseStep: ex.f1! },
    pair2: { trueStep: ex.t2!, falseStep: ex.f2! },
  })
}
const settle = (i: QueryDiffInput) => settleQueryDifferentialRound(decidingRound(sixArmRound(i)))

describe('query_differential: an error envelope under 200 still rejects after the precedence reorder', () => {
  it('the corpus pin (false arms split only by a resolver error envelope) rejects false_arm_error at f1', () => {
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    assert.ok(pin.exchanges.every(e => e.status === 200))
    const i = input(e => e.body)
    assert.equal(i.roundCanaries.round_1.kind, 'host_minted')
    assert.equal(i.roundCanaries.round_2.kind, 'host_minted')
    const v = settle(i)
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'false_arm_error')
    assert.equal(v.witnessExchangeId, 'f1')
  })

  it('the same envelope on the true arms rejects true_arm_error, never confirms', () => {
    const v = settle(
      input(e => pin.exchanges.find(x => x.id === (e.id.startsWith('t') ? 'f1' : 'b1'))!.body),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'true_arm_error')
    assert.equal(v.witnessExchangeId, 't1')
  })

  it('vulnerable twin: the false arms answering found=false with no error envelope confirm', () => {
    const v = settle(input(e => (e.id.startsWith('f') ? '{"data":{"found":false}}' : e.body)))
    assert.equal(v.reasonCode, 'confirmed')
  })
})
