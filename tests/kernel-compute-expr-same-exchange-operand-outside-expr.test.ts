/**
 * Rung-1 (<5s, zero LLM) proof for the `compute_expr` operand custody on the `algebraic_eval` round (P2-2D-4a1):
 * challenge operands sent in sibling fields outside the expression let a clean app compute the product with ordinary
 * arithmetic (qty * price), so a round whose operand rides outside its slot never confirms (`operand_outside_expr`),
 * and a bare operand in another arm's request is `bare_operand_request`. The vulnerable twin (operands only inside the
 * template carrier, evaluated server-side) keeps confirming. The recorded legacy BH89 pins replay as rejections.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  buildAlgebraicRound,
  observedId,
  reasonOf,
  replayLegacyComputeExprPin,
  settleBuilt,
  type DraftArm,
} from './helpers/algebraic-eval-round-kit.ts'

/** Append a sibling leaf (and its raw plane) to a decoded request arm. */
function addSibling(a: DraftArm, path: string, value: string): void {
  if (a.request.kind !== 'decoded') return
  a.request.leaves = [...a.request.leaves, { path, value }]
  a.request.planes = [...a.request.planes, `${path}=${value}`]
}

describe('compute_expr operand-outside-expression guard (@kernel)', () => {
  it('vulnerable twin: template-evaluated slot with operand-free sibling fields confirms', () => {
    assert.equal(reasonOf(settleBuilt(buildAlgebraicRound())), 'confirmed')
  })

  it('clean app computing qty * price from operands sent beside the expression does not confirm', () => {
    const b = buildAlgebraicRound()
    const [qty, price] = b.operands[1]!
    const c = b.round.challenges[1]!
    for (const d of [
      c.delivery,
      ...[c.separatorTwin, c.malformedTwin].flatMap(t =>
        t.kind === 'observed' ? [t.delivery] : [],
      ),
    ]) {
      const a = b.arm(d.kind === 'stored' ? d.store : observedId(d))
      addSibling(a, 'json:qty', qty)
      addSibling(a, 'json:price', price)
    }
    assert.notEqual(reasonOf(settleBuilt(b)), 'confirmed')
  })

  it('an operand riding a sibling leaf of its own request is app arithmetic (operand_outside_expr)', () => {
    const b = buildAlgebraicRound()
    const probe = b.arm(b.round.probe)
    if (probe.request.kind === 'decoded')
      probe.request.planes = [...probe.request.planes, `qty=${b.operands[1]![0]}`]
    assert.equal(reasonOf(settleBuilt(b)), 'operand_outside_expr')
  })

  it("a challenge's bare operand in another arm's request rejects (bare_operand_request)", () => {
    const b = buildAlgebraicRound()
    const ctl = b.arm(observedId(b.round.control.delivery))
    if (ctl.request.kind === 'decoded')
      ctl.request.planes = [...ctl.request.planes, `ref=${b.operands[1]![0]}`]
    assert.equal(reasonOf(settleBuilt(b)), 'bare_operand_request')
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
  input: unknown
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
    it('is a rejecting FP case with rejecting variants', () => {
      assert.equal(corpus.id, caseId)
      assert.equal(corpus.side, 'fp')
      assert.equal(corpus.expected.confirmed, false)
      assert.ok(corpus.kernelPins.some(p => p.side === 'fp'))
    })

    for (const p of corpus.kernelPins) {
      it(`${p.side} ${p.id}: the recorded legacy pin replays as a rejection`, () => {
        const r = replayLegacyComputeExprPin(p.input)
        assert.equal(r.ok, false, `${p.id}: ${reasonOf(r)}`)
      })
    }
  })
}
