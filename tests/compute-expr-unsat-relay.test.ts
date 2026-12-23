/**
 * P2-2D-4a1: the `compute_expr` custody relay over the sealed `algebraic_eval` round. `dispatchNonAuthzCustody` settles
 * the round on the adapter and relays its verdict verbatim: a confirmation witnesses the round's probe; a miss keeps
 * the adapter's stage code as the reason code, its reason (`<code>[:<id>]`) and its next move as the one missing piece
 * of evidence. The round's miss is not an obligation diff, so no `compute_expr` rejection carries `obligationUnsat`
 * through `relayCustodyOutcome` (the timing-dose relay keeps its own). The recorded legacy straddle pins replay as
 * rejections through the same relay.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import type { AlgebraicEvalRound } from '../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import { relayCustodyOutcome } from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import {
  buildAlgebraicRound,
  legacyComputeExprRound,
  setText,
  type BuiltRound,
} from './helpers/algebraic-eval-round-kit.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const corpus = JSON.parse(
  readFileSync(
    join(ROOT, 'tests', 'parity', 'corpus', 'r305-c60-compute-expr-straddle-fp.json'),
    'utf8',
  ),
) as { readonly kernelPins: readonly { readonly id: string; readonly input: unknown }[] }

const dispatch = (round: AlgebraicEvalRound) =>
  dispatchNonAuthzCustody({ family: 'compute_expr', input: round })
const dispatchBuilt = (b: BuiltRound) => dispatch(b.round as AlgebraicEvalRound)

describe('P2-2D-4a1: compute_expr relays the algebraic_eval round verdict', () => {
  it('a confirming round relays a confirmation witnessed by the round probe', () => {
    const b = buildAlgebraicRound()
    const out = dispatchBuilt(b)
    assert.ok(out.confirmed)
    const { witness, ...relayed } = out
    assert.deepEqual({ ...witness }, { confirmed: true, reason: 'confirmed' })
    assert.ok(Object.isFrozen(witness))
    assert.deepEqual(
      relayed,
      {
        family: 'compute_expr',
        oracle: 'algebraic_eval',
        confirmed: true,
        reasonCode: 'confirmed',
        reason: 'confirmed',
        witnessId: b.round.probe,
        missingEvidence: [],
      },
    )
    assert.ok(Object.isFrozen(out))
  })

  it('a miss relays its stage code, reason and next move, never an obligationUnsat', () => {
    const b = buildAlgebraicRound()
    setText(b.arm(b.round.probe), '<p>no answer</p>')
    const out = dispatchBuilt(b)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'causal_effect_unwitnessed')
    assert.equal(out.reason, 'challenge_unsolved')
    assert.equal(out.witnessId, null)
    assert.deepEqual(out.missingEvidence, ['redraw_host_entropy'])
    assert.ok(!('obligationUnsat' in out))
    const relayed = relayCustodyOutcome(out, '/api/v1/preview', {}, 'hint')
    assert.equal(relayed.confirmed, false)
    assert.ok(!relayed.confirmed && relayed.reasonCode === 'causal_effect_unwitnessed')
    assert.ok(!('obligationUnsat' in relayed))
  })

  for (const p of corpus.kernelPins) {
    it(`${p.id}: the recorded legacy pin relays as a rejection`, () => {
      const out = dispatch(legacyComputeExprRound(structuredClone(p.input)))
      assert.equal(out.confirmed, false, `${p.id}: ${out.reason}`)
      assert.ok(out.reasonCode.startsWith('causal_'))
      assert.equal(out.missingEvidence.length, 1)
      assert.ok(!('obligationUnsat' in out))
    })
  }
})
