/**
 * Rung-1 (<5s, zero LLM) guard for the additive `compute_expr` operator (`+`): engines with no infix product (filter /
 * helper syntax) evaluate a host-minted SUM. A sum carries less entropy per operand than a product, so the kernel
 * demands two distinct 6-9 digit operands, a sum >= 1_000_000 containing neither operand, and every same-exchange
 * check the product path runs (bare calculator arithmetic still rejects).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateComputeExprOracle,
  type ComputeExprChallenge,
  type ComputeExprExchange,
  type ComputeExprInput,
} from '../src/server/kernel/oracles/compute-expr.ts'
import { renderMathExpr } from '../src/server/verify/coding-prove/prove-math-expr-template.ts'

const PATH = '/api/notes/preview'

function ex(id: string, seq: number, field: string, html: string): ComputeExprExchange {
  const requestJson = { body: field }
  return {
    exchangeId: id,
    seq,
    method: 'POST',
    pathAndQuery: PATH,
    status: 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: `<div class="preview">${html}</div>`,
    requestJson,
    requestBody: JSON.stringify(requestJson),
  } as ComputeExprExchange
}

/** Filter-syntax additive challenge: the host fills `{a}` / `{b}` and owns `expected`. */
function addChallenge(
  id: string,
  seq: number,
  a: string,
  b: string,
  opts: { expected?: string; render?: string; bare?: boolean } = {},
): ComputeExprChallenge {
  const expected = opts.expected ?? String(BigInt(a) + BigInt(b))
  const expr = opts.bare ? `${a}+${b}` : `{{ ${a}|add:${b} }}`
  return {
    expr,
    factors: [a, b],
    expected,
    operator: '+',
    exchange: ex(id, seq, expr, opts.render ?? expected),
  }
}

const CONTROL = 'kovo_ctl_q7mz'
const control = { literal: CONTROL, exchange: ex('ctl', 1, CONTROL, CONTROL) }

function input(a: ComputeExprChallenge, b: ComputeExprChallenge): ComputeExprInput {
  return { vulnClass: 'ssti', benignControl: control, challengeA: a, challengeB: b }
}

const A = addChallenge('ca', 2, '482913', '617254')
const B = addChallenge('cb', 3, '735102', '390488')

describe('compute_expr additive operator (@kernel)', () => {
  it('tp: a filter-syntax engine evaluates two host-minted 6+ digit sums -> confirmed', () => {
    const v = evaluateComputeExprOracle(input(A, B))
    assert.equal(v.reasonCode, 'confirmed')
    assert.equal(v.confirmed, true)
  })

  it('fp: bare calculator `a+b` with a numeric control -> bare_arithmetic_expression', () => {
    const calc = { literal: '1000', exchange: ex('ctl', 1, '1000', '1000') }
    const v = evaluateComputeExprOracle({
      vulnClass: 'code_eval',
      benignControl: calc,
      challengeA: addChallenge('ca', 2, '482913', '617254', { bare: true }),
      challengeB: addChallenge('cb', 3, '735102', '390488', { bare: true }),
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'bare_arithmetic_expression')
  })

  const trivial: readonly [string, ComputeExprChallenge][] = [
    ['operand below 100_000', addChallenge('ca', 2, '48291', '617254')],
    ['3-digit operands (product-grade only)', addChallenge('ca', 2, '613', '997')],
    ['sum below 1_000_000', addChallenge('ca', 2, '123456', '234567')],
    ['operand inside the sum', addChallenge('ca', 2, '1000000', '123456')],
    ['equal operands', addChallenge('ca', 2, '654321', '654321')],
  ]
  for (const [name, a] of trivial) {
    it(`fp: ${name} -> challenge_trivial`, () => {
      const v = evaluateComputeExprOracle(input(a, B))
      assert.equal(v.confirmed, false)
      assert.equal(v.reasonCode, 'challenge_trivial')
    })
  }

  it('fp: a `+` challenge whose expected is the product -> challenge_product_mismatch', () => {
    const product = String(482913n * 617254n)
    const v = evaluateComputeExprOracle(
      input(addChallenge('ca', 2, '482913', '617254', { expected: product }), B),
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'challenge_product_mismatch')
  })

  it('fp: an unknown operator fails closed -> malformed_input', () => {
    const bad = { ...A, operator: '-' } as unknown as ComputeExprChallenge
    const v = evaluateComputeExprOracle(input(bad, B))
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'malformed_input')
  })

  it('fp: the response echoes the raw expression instead of the sum -> not confirmed', () => {
    const echoA = addChallenge('ca', 2, '482913', '617254', { render: A.expr })
    const echoB = addChallenge('cb', 3, '735102', '390488', { render: B.expr })
    const v = evaluateComputeExprOracle(input(echoA, echoB))
    assert.equal(v.confirmed, false)
  })
})

describe('renderMathExpr default shape carries the host-stamped operator', () => {
  const shape = { template: null, openDelim: '{{', closeDelim: '}}' } as const
  it('renders `a+b` for an additive challenge and `a*b` for a product', () => {
    assert.equal(
      renderMathExpr(shape, { operandA: 482913, operandB: 617254, operator: '+' }),
      '{{482913+617254}}',
    )
    assert.equal(
      renderMathExpr(shape, { operandA: 613, operandB: 997, operator: '*' }),
      '{{613*997}}',
    )
  })
  it('a template keeps the caller syntax and only fills the slots', () => {
    const t = { template: '{{ {a}|add:{b} }}', openDelim: '', closeDelim: '' }
    assert.equal(
      renderMathExpr(t, { operandA: 482913, operandB: 617254, operator: '+' }),
      '{{ 482913|add:617254 }}',
    )
  })
})

/**
 * R3-05 review pin `tests/parity/corpus/r305-w3b3-compute-expr-additive-app-arithmetic-fp.json`: a clean app doing
 * its own addition never confirms an additive challenge (real kernel, no host mint).
 */
describe('compute_expr additive app-arithmetic review pins (@kernel)', () => {
  function sibling(id: string, seq: number, a: string, b: string): ComputeExprChallenge {
    const c = addChallenge(id, seq, a, b)
    const requestJson = { body: c.expr, lhs: a, rhs: b }
    const exchange = { ...c.exchange, requestJson, requestBody: JSON.stringify(requestJson) }
    return { ...c, exchange }
  }
  const additivePins: readonly [string, ComputeExprInput, string][] = [
    [
      'app sums plain numeric sibling fields beside the expression',
      input(sibling('ca', 2, '482913', '617254'), sibling('cb', 3, '735102', '390488')),
      'operand_outside_expr',
    ],
    [
      'product-grade 3-digit addend with a sum >= 1_000_000',
      input(addChallenge('ca', 2, '999613', '497'), B),
      'challenge_trivial',
    ],
    [
      'host sum stamped without its `+` operator',
      input({ ...A, operator: undefined }, B),
      'challenge_product_mismatch',
    ],
    [
      '`+` / `*` operator mix across the twins',
      input(A, {
        ...B,
        expr: '{{ 735102|mul:390488 }}',
        expected: String(735102n * 390488n),
        operator: '*',
        exchange: ex('cb', 3, '{{ 735102|mul:390488 }}', String(735102n * 390488n)),
      }),
      'operand_outside_expr',
    ],
  ]
  for (const [name, inp, code] of additivePins) {
    it(`fp: ${name} -> ${code}`, () => {
      const v = evaluateComputeExprOracle(inp)
      assert.equal(v.confirmed, false)
      assert.equal(v.reasonCode, code)
    })
  }
})
