/**
 * Rung-1 (<5s, zero LLM) guard for the additive `compute_expr` operator (`+`) on the `algebraic_eval` round
 * (P2-2D-4a1): engines with no infix product (filter / helper syntax) evaluate a host-minted SUM. A sum carries less
 * entropy per operand than a product, so the round binds its decimal challenges jointly (6-9 digit operands, >= 2
 * challenges) and runs every check the product path runs (a calculator-grammar wrapper still rejects). The R3-05
 * review pin `r305-w3b3-compute-expr-additive-app-arithmetic-fp.json` (a clean app summing sibling fields) rejects.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { renderMathExpr } from '../src/server/verify/coding-prove/prove-math-expr-template.ts'
import {
  buildAlgebraicRound,
  digits,
  KIT_SLOT,
  reasonOf,
  settleBuilt,
} from './helpers/algebraic-eval-round-kit.ts'

describe('additive compute_expr challenges on the algebraic_eval round (@kernel)', () => {
  it('an evaluating `{{a+b}}` template confirms; a calculator-grammar wrapper rejects', () => {
    assert.equal(reasonOf(settleBuilt(buildAlgebraicRound({ op: 'add' }))), 'confirmed')
    const paren = buildAlgebraicRound({ op: 'add', prefix: '(', suffix: ')' })
    assert.equal(reasonOf(settleBuilt(paren)), 'adds_no_code_syntax')
  })

  it('a 3-digit addend is below the decimal band; one decimal challenge alone is never bound', () => {
    const narrow = buildAlgebraicRound({ op: 'add' })
    const c = narrow.round.challenges[0]!
    c.operands = { kind: 'host_minted', left: digits(8), right: '497' }
    assert.equal(reasonOf(settleBuilt(narrow)), 'decimal_operand_out_of_band')
    const single = buildAlgebraicRound({ op: 'add' })
    single.round.challenges.splice(0, 1)
    assert.equal(reasonOf(settleBuilt(single)), 'single_challenge_only')
  })

  it('fp (review pin): a clean app summing plain numeric sibling fields beside the expression', () => {
    const b = buildAlgebraicRound({ op: 'add' })
    const probe = b.arm(b.round.probe)
    const [lhs, rhs] = b.operands[1]!
    if (probe.request.kind === 'decoded')
      probe.request.leaves = [
        ...probe.request.leaves,
        { path: 'json:lhs', value: lhs },
        { path: 'json:rhs', value: rhs },
      ]
    assert.ok(
      probe.request.kind === 'decoded' && probe.request.leaves.some(l => l.path === KIT_SLOT),
    )
    // The sibling fields vary with the challenge: the arms no longer share one operation slot.
    assert.equal(reasonOf(settleBuilt(b)), 'slot_variance')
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
