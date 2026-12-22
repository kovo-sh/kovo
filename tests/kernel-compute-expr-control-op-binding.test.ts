// @kernel
/**
 * compute_expr control / operation binding on the `algebraic_eval` round (P2-2D-4a1): the benign control and every
 * twin must witness the SAME operation slot the challenges evaluate. On a multiplexed endpoint (one `POST /graphql`
 * route, many decoded operations) a control sent through another operation (a different non-slot leaf) or another
 * route says nothing about the challenged operation: same-slot invariance rejects it (`slot_variance`). Vulnerable
 * twin: control, twins and challenges all ride the one operation and keep confirming. The recorded legacy two-step
 * stored pins (`r3-05-compute-expr-two-step-fp.json`) replay as rejections.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  buildAlgebraicRound,
  KIT_SLOT,
  reasonOf,
  replayLegacyComputeExprPin,
  settleBuilt,
  type BuiltRound,
  type DraftArm,
} from './helpers/algebraic-eval-round-kit.ts'

/** The control's request arm (the store of a stored control). */
const controlRequest = (b: BuiltRound): DraftArm => {
  const d = b.round.control.delivery
  return b.arm(d.kind === 'stored' ? d.store : d.arm)
}

/** Re-point one request arm at another operation: its non-slot `json:title` leaf (the operation) changes. */
function otherOperation(a: DraftArm): void {
  assert.equal(a.request.kind, 'decoded')
  if (a.request.kind !== 'decoded') return
  a.request.leaves = a.request.leaves.map(l =>
    l.path === KIT_SLOT ? l : { ...l, value: 'noteOp' },
  )
}

describe('compute_expr benign control is bound to the challenged operation (@kernel)', () => {
  it('tp twin: control, twins and challenges ride one operation and confirm', () => {
    assert.equal(reasonOf(settleBuilt(buildAlgebraicRound())), 'confirmed')
    assert.equal(reasonOf(settleBuilt(buildAlgebraicRound({ mode: 'stored' }))), 'confirmed')
  })

  it('fp: a control sent through another operation on the same route does not license a confirm', () => {
    const b = buildAlgebraicRound()
    otherOperation(controlRequest(b))
    assert.equal(reasonOf(settleBuilt(b)), 'slot_variance')
  })

  it('fp: a control (or a twin) sent to another route rejects', () => {
    const b = buildAlgebraicRound()
    const ctl = controlRequest(b)
    if (ctl.request.kind === 'decoded') ctl.request.route = 'POST /api/v1/notes'
    assert.equal(reasonOf(settleBuilt(b)), 'slot_variance')
    const t = buildAlgebraicRound({ mode: 'stored' })
    const twin = t.round.challenges[0]!.separatorTwin
    assert.ok(twin.kind === 'observed' && twin.delivery.kind === 'stored')
    otherOperation(t.arm(twin.delivery.store))
    assert.equal(reasonOf(settleBuilt(t)), 'slot_variance')
  })
})

describe('compute_expr stored two-step legacy pins replay as rejections (@kernel)', () => {
  const corpus = JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity', 'corpus', 'r3-05-compute-expr-two-step-fp.json'),
      'utf8',
    ),
  ) as { storedPins: { id: string; side: string; input: unknown }[] }

  it('every recorded two-step pin (fp and the pre-cutover twin) rejects', () => {
    assert.ok(corpus.storedPins.length > 0)
    for (const p of corpus.storedPins) {
      const r = replayLegacyComputeExprPin(p.input)
      assert.equal(r.ok, false, `${p.id}: ${reasonOf(r)}`)
    }
  })
})
