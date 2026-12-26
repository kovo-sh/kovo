/**
 * @kernel
 * pmr-5f2694bbd815: `settleQueryDifferentialRound` judges an arm's error outcome (wire status or a GraphQL / JSON-RPC
 * envelope error under `200`) only after custody, host order and the request plane hold, in the effect's baseline /
 * true / false group order. An arm the round host never stamped, a mis-ordered window or a contradicted / lossy request
 * that also came back non-2xx stays integrity / flash-suppliable / inconclusive, never a refutation (a retest reads a
 * refutation as fixed). The rejecting FP pin is `r305-qdiff-error-precedence-5f2694bbd815-fp`. Synthetic (`app-a`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { FirstOrderQueryDiffRound } from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import { settleQueryDifferentialRound } from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import {
  decidingRound,
  sixArmRound,
  withHostCanaries,
  type QueryDiffExchange,
  type QueryDiffInput,
} from './helpers/query-diff-canaries.ts'
import type { OutcomeExchange } from '../src/server/kernel/support/typed-outcome.ts'

const CASE = 'r305-qdiff-error-precedence-5f2694bbd815-fp'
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
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly exchanges: readonly PinExchange[]
}

const exchange = (e: PinExchange, seq: number): QueryDiffExchange => ({
  exchangeId: e.id,
  seq,
  method: 'GET',
  pathAndQuery: e.pathAndQuery,
  status: e.status,
  responseHeaders: e.responseHeaders,
  responseBody: e.body,
})
const ex = Object.fromEntries(pin.exchanges.map((e, k) => [e.id, exchange(e, k + 1)]))
const fixture = (
  arm: (id: string) => QueryDiffExchange,
): Omit<QueryDiffInput, 'roundCanaries'> => ({
  vulnClass: 'sqli_boolean',
  baseline: arm('b1'),
  pair1: { trueStep: arm('t1'), falseStep: arm('f1') },
  pair2: { trueStep: arm('t2'), falseStep: arm('f2') },
})
/** The same window with every arm a single-key whole `200` that splits true from false (the vulnerable twin). */
const okInput = (): QueryDiffInput =>
  withHostCanaries(
    fixture(id => {
      const e = ex[id]!
      return {
        ...e,
        pathAndQuery: e.pathAndQuery.split('&', 1)[0]!,
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ found: !id.startsWith('f') }),
      }
    }),
  )
/** The pin's send-ordered arms as recorded (`f1`: repeated query key + `500`), with the twin's host-minted canaries. */
const pinInput = (): QueryDiffInput => ({
  ...fixture(id => ex[id]!),
  roundCanaries: okInput().roundCanaries,
})
type Arms = {
  -readonly [K in keyof FirstOrderQueryDiffRound['arms']]: FirstOrderQueryDiffRound['arms'][K]
}
const settle = (input: QueryDiffInput, edit: (arms: Arms) => void = () => {}) => {
  const round = sixArmRound(input)
  const arms = { ...round.arms } as Arms
  edit(arms)
  return settleQueryDifferentialRound(decidingRound({ ...round, arms }))
}
const serverError = <T extends OutcomeExchange>(e: T): T => ({
  ...e,
  status: 500,
  responseHeaders: { 'content-type': 'text/plain' },
  responseBody: 'internal error',
})
const notRefuted = (code: string) =>
  assert.ok(!isKernelRefutation(code), `${code} must not read as a refutation`)

describe('query_differential: error outcomes judge after custody, order and request plane', () => {
  it('the corpus pin (contradicted request on a 500 arm) rejects request_contradicted, never a refutation', () => {
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    assert.ok(
      pin.covers.files.includes(
        'src/server/kernel/causal/adapters/observational-quotient-adapter.ts',
      ),
    )
    const v = settle(pinInput())
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'request_contradicted')
    notRefuted(v.reasonCode)
  })

  it('an arm the round host never stamped that came back 500 rejects arm_unstamped (integrity)', () => {
    const v = settle(okInput(), a => {
      a.false_1 = { ...serverError(a.false_1), stamp: { kind: 'unstamped' } }
    })
    assert.equal(v.reasonCode, 'arm_unstamped')
    assert.equal(classifyKernelRejectCode(v.reasonCode), 'integrity')
    notRefuted(v.reasonCode)
  })

  it('a mis-ordered window with an erroring arm rejects arms_not_ordered', () => {
    const v = settle(okInput(), a => {
      a.false_2 = { ...serverError(a.false_2), stamp: a.base_1.stamp }
    })
    assert.equal(v.reasonCode, 'arms_not_ordered')
    notRefuted(v.reasonCode)
  })

  it('a second varying request leaf on an erroring arm rejects slot_variance, not true_arm_error', () => {
    const v = settle(okInput(), a => {
      a.true_2 = { ...serverError(a.true_2), pathAndQuery: `${a.true_2.pathAndQuery}&page=2` }
    })
    assert.equal(v.reasonCode, 'slot_variance')
    notRefuted(v.reasonCode)
  })

  it('true_1 ok, false_1 and true_2 erroring: true_arm_error (the effect group order), not false_arm_error', () => {
    const v = settle(okInput(), a => {
      a.false_1 = serverError(a.false_1)
      a.true_2 = serverError(a.true_2)
    })
    assert.equal(v.reasonCode, 'true_arm_error')
    assert.equal(v.witnessExchangeId, 't2')
  })

  it('a GraphQL / JSON-RPC envelope error under 200 on a custody-clean round still rejects', () => {
    const v = settle(okInput(), a => {
      a.false_2 = {
        ...a.false_2,
        responseBody: JSON.stringify({ errors: [{ message: 'bad input' }] }),
      }
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'false_arm_error')
    assert.equal(v.witnessExchangeId, 'f2')
  })

  it('the vulnerable twin (every arm a whole 200) confirms', () => {
    assert.equal(settle(okInput()).reasonCode, 'confirmed')
  })
})
