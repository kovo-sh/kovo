/**
 * Rung-1 (<5s, zero LLM) proof for the `compute_expr` same_exchange path: challenge operands sent in sibling fields
 * outside the expression let a clean app compute the product with ordinary arithmetic (qty * price). The stored path
 * rejects this as `operand_outside_expr` (R3-05 C27-W1-K1); the default same_exchange path must not confirm it either.
 * The vulnerable twin (operands only inside the template carrier, evaluated server-side) must keep confirming.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  evaluateComputeExprOracle,
  type ComputeExprExchange,
  type ComputeExprInput,
} from '../src/server/kernel/oracles/compute-expr.ts'

const ROUTE = '/api/orders'
const LITERAL = 'Gift wrap please'

function order(
  exchangeId: string,
  seq: number,
  fields: { note: string; qty: number; price: number },
  response: Record<string, unknown>,
): ComputeExprExchange {
  return {
    exchangeId,
    seq,
    method: 'POST',
    pathAndQuery: ROUTE,
    status: 201,
    responseHeaders: { 'content-type': 'application/json' },
    responseJson: response,
    responseBody: JSON.stringify(response),
    requestJson: fields,
    requestBody: JSON.stringify(fields),
  }
}

/** Clean order API: renders `total = qty * price`, never evaluates `note`. */
function cleanArithmeticOrders(): ComputeExprInput {
  return {
    vulnClass: 'ssti',
    benignControl: {
      literal: LITERAL,
      exchange: order('ctl', 1, { note: LITERAL, qty: 7, price: 9 }, { id: 'ord_0', total: 63 }),
    },
    challengeA: {
      expr: '123*4567',
      factors: ['123', '4567'],
      expected: '561741',
      exchange: order(
        'ca',
        2,
        { note: '{{123*4567}}', qty: 123, price: 4567 },
        { id: 'ord_1', total: 561741 },
      ),
    },
    challengeB: {
      expr: '271*3049',
      factors: ['271', '3049'],
      expected: '826279',
      exchange: order(
        'cb',
        3,
        { note: '{{271*3049}}', qty: 271, price: 3049 },
        { id: 'ord_2', total: 826279 },
      ),
    },
  }
}

/** Vulnerable twin: `note` is rendered through a template engine; qty/price carry no challenge operand. */
function templateEvaluatingOrders(): ComputeExprInput {
  return {
    vulnClass: 'ssti',
    benignControl: {
      literal: LITERAL,
      exchange: order(
        'ctl',
        1,
        { note: LITERAL, qty: 1, price: 5 },
        { id: 'ord_0', note: LITERAL, total: 5 },
      ),
    },
    challengeA: {
      expr: '123*4567',
      factors: ['123', '4567'],
      expected: '561741',
      exchange: order(
        'ca',
        2,
        { note: '{{123*4567}}', qty: 1, price: 5 },
        { id: 'ord_1', note: '561741', total: 5 },
      ),
    },
    challengeB: {
      expr: '271*3049',
      factors: ['271', '3049'],
      expected: '826279',
      exchange: order(
        'cb',
        3,
        { note: '{{271*3049}}', qty: 1, price: 5 },
        { id: 'ord_2', note: '826279', total: 5 },
      ),
    },
  }
}

describe('compute_expr same_exchange operand-outside-expression guard (@kernel)', () => {
  it('vulnerable twin: template-evaluated note with operand-free sibling fields confirms', () => {
    const v = evaluateComputeExprOracle(templateEvaluatingOrders())
    assert.equal(v.confirmed, true, v.reasonCode)
    assert.equal(v.reasonCode, 'confirmed')
  })

  it('clean app computing qty * price from operands sent beside the expression does not confirm', () => {
    const v = evaluateComputeExprOracle(cleanArithmeticOrders())
    assert.equal(
      v.confirmed,
      false,
      `clean arithmetic confirmed as template evaluation: ${v.reasonCode}`,
    )
    assert.notEqual(v.rejectedBy, null)
  })
})

const CASE_IDS = [
  'bh89-compute-expr-same-exchange-operand-outside-expr-fp',
  'bh89-r305-review7-stored-eval-word-operands-fp',
  'bh89-r305-review8-same-exchange-shared-factor-sibling-fp',
  'bh89-compute-expr-stored-date-header-id-collision-fp',
  'bh89-r305-stored-non-record-location-header-token-fp',
]
type Pin = {
  id: string
  side: 'fp' | 'tp'
  input: ComputeExprInput
  expected: { confirmed: boolean; reasonCode: string }
}
type Case = { id: string; side: string; expected: { confirmed: boolean }; kernelPins: Pin[] }
const load = (id: string): Case =>
  JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as Case

for (const caseId of CASE_IDS) {
  const corpus = load(caseId)
  describe(`compute_expr operand custody corpus pins: ${caseId} (@kernel)`, () => {
    it('is a rejecting FP case with rejecting variants and clean twins', () => {
      assert.equal(corpus.id, caseId)
      assert.equal(corpus.side, 'fp')
      assert.equal(corpus.expected.confirmed, false)
      assert.ok(corpus.kernelPins.some(p => p.side === 'fp'))
      assert.ok(corpus.kernelPins.some(p => p.side === 'tp'))
    })

    for (const p of corpus.kernelPins) {
      it(`${p.side} ${p.id} -> ${p.expected.reasonCode}`, () => {
        const v = evaluateComputeExprOracle(p.input)
        assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
        assert.equal(v.confirmed, p.expected.confirmed, p.id)
      })
    }
  })
}
