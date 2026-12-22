// @kernel
/**
 * Two-step stored/workflow `compute_expr` on the `algebraic_eval` round (P2-2D-4a1): every `storedPins` entry the
 * deleted legacy oracle recorded (two-step, bare-operand, formula-cell, calculator-slot-edge and render-operation
 * binding cases; 3-4 digit factors, no host twins) replays through the adapter as a rejection, and the stored round's
 * fail-closed guards hold on a confirming store -> render twin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildAlgebraicRound,
  observedId,
  reasonOf,
  replayLegacyComputeExprPin,
  setText,
  settleBuilt,
} from './helpers/algebraic-eval-round-kit.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORACLE_FILE = 'src/server/kernel/oracles/compute-expr.ts'
const CASES = [
  'r3-05-compute-expr-two-step-fp',
  'r3-05-compute-expr-stored-bare-operand-fp',
  'r3-05-compute-expr-stored-formula-cell-fp',
  'r3-05-compute-expr-stored-calc-slot-edge-fp',
  'r3-05-compute-expr-stored-render-op-binding-fp',
] as const

interface StoredCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  storedPins: { id: string; side: 'fp' | 'tp'; input: unknown }[]
}
const load = (id: string): StoredCase =>
  JSON.parse(readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${id}.json`), 'utf8')) as StoredCase

for (const id of CASES) {
  const c = load(id)
  describe(`compute_expr stored legacy pins: ${id} (@kernel)`, () => {
    it('is a rejecting FP case that keeps citing the deleted oracle', () => {
      assert.equal(c.id, id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.covers.files.includes(ORACLE_FILE))
      const ids = c.storedPins.map(p => p.id)
      assert.ok(ids.length > 0)
      assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
    })
    for (const p of c.storedPins) {
      it(`${p.side} ${p.id} replays as a rejection`, () => {
        const r = replayLegacyComputeExprPin(structuredClone(p.input))
        assert.equal(r.ok, false, `${p.id}: ${reasonOf(r)}`)
      })
    }
  })
}

describe('compute_expr stored round guards (@kernel)', () => {
  it('the store -> render twin confirms on its own render', () => {
    assert.equal(reasonOf(settleBuilt(buildAlgebraicRound({ mode: 'stored' }))), 'confirmed')
  })

  it('an answer already in the control render rejects (answer_in_baseline)', () => {
    const b = buildAlgebraicRound({ mode: 'stored' })
    setText(b.arm(observedId(b.round.control.delivery)), `<p>${b.answers[0]}</p>`)
    assert.equal(reasonOf(settleBuilt(b)), 'answer_in_baseline')
  })

  it('a render request that carries the expression rejects (eval_request_carries_expr)', () => {
    const b = buildAlgebraicRound({ mode: 'stored' })
    const render = b.arm(b.round.probe)
    if (render.request.kind === 'decoded')
      render.request.planes = [...render.request.planes, b.exprs[1]!]
    assert.equal(reasonOf(settleBuilt(b)), 'eval_request_carries_expr')
  })

  it('a render read before its store completed rejects (order_violation)', () => {
    const b = buildAlgebraicRound({ mode: 'stored' })
    const d = b.round.challenges[1]!.delivery
    assert.equal(d.kind, 'stored')
    if (d.kind !== 'stored') return
    const [store, render] = [b.arm(d.store), b.arm(d.render)]
    ;[store.span, render.span] = [render.span, store.span]
    assert.equal(reasonOf(settleBuilt(b)), 'order_violation')
  })

  it('a same-exchange control beside stored challenges rejects (delivery_mode_mixed)', () => {
    const b = buildAlgebraicRound({ mode: 'stored' })
    const d = b.round.control.delivery
    assert.equal(d.kind, 'stored')
    if (d.kind === 'stored') b.round.control.delivery = { kind: 'same_exchange', arm: d.store }
    b.round.ledger = b.round.ledger.filter(
      a => d.kind !== 'stored' || a.exchangeId !== d.render,
    )
    assert.equal(reasonOf(settleBuilt(b)), 'delivery_mode_mixed')
  })
})
