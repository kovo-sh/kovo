/**
 * C60-1FILE-COMPUTE-EXPR, cut over to the `algebraic_eval` round (P2-2D-4a1): host order is the one shared host clock
 * (a control, twin or store not completed before the arm it must precede rejects), and response text is read only
 * from a whole capture (a cut one fails closed as `arm_truncated`). The rejecting FP pins recorded by the deleted
 * legacy oracle (`r305-c60-compute-expr-straddle-fp.json`, `r305-c60-compute-expr-review-cut-replay-fp.json`) replay
 * through the adapter as rejections, their pre-cutover clean twins included (3-4 digit factors, no host twins).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildAlgebraicRound,
  observedId,
  reasonOf,
  replayLegacyComputeExprPin,
  settleBuilt,
} from './helpers/algebraic-eval-round-kit.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-compute-expr-straddle-fp'
const REVIEW_ID = 'r305-c60-compute-expr-review-cut-replay-fp'
const ORACLE_FILE = 'src/server/kernel/oracles/compute-expr.ts'
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly input: unknown
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const readJson = (rel: string): unknown => JSON.parse(readFileSync(join(ROOT, rel), 'utf8'))
type Case = {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly kernelPins: readonly Pin[]
}
const corpus = readJson(`tests/parity/corpus/${CASE_ID}.json`) as Case
const review = readJson(`tests/parity/corpus/${REVIEW_ID}.json`) as Case

describe('C60-1FILE-COMPUTE-EXPR compute_expr on the algebraic_eval round (@kernel)', () => {
  it('the corpus cases are rejecting FPs that keep citing the deleted oracle', () => {
    for (const c of [corpus, review]) {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.covers.files.includes(ORACLE_FILE))
      const ids = c.kernelPins.map(p => p.id)
      assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
    }
    assert.ok(corpus.kernelPins.some(p => p.side === 'fp'))
    assert.ok(
      review.kernelPins.some(p => p.expected.reasonCode === 'privileged_actor_arithmetic_only'),
    )
  })

  for (const p of [...corpus.kernelPins, ...review.kernelPins]) {
    it(`${p.side.toUpperCase()} ${p.id} replays as a rejection`, () => {
      const r = replayLegacyComputeExprPin(structuredClone(p.input))
      assert.equal(r.ok, false, `${p.id}: ${reasonOf(r)}`)
      assert.ok(Object.isFrozen(r))
      assert.deepEqual(replayLegacyComputeExprPin(structuredClone(p.input)), r, 'deterministic')
    })
  }

  it('order is the one host clock: a control still in flight when a twin is sent rejects', () => {
    const b = buildAlgebraicRound()
    const ctl = b.round.control.delivery
    assert.equal(ctl.kind, 'same_exchange')
    const twin = b.round.challenges[0]!.separatorTwin
    assert.ok(twin.kind === 'observed' && twin.delivery.kind === 'same_exchange')
    const c = b.arm(observedId(ctl))
    const t = b.arm(twin.delivery.arm)
    c.span = { ...c.span, endNs: String(BigInt(t.span.startNs) + 1n) }
    assert.equal(reasonOf(settleBuilt(b)), 'order_violation')
  })

  it('a cut capture anywhere in a stored round fails closed; the uncut twin confirms', () => {
    assert.equal(reasonOf(settleBuilt(buildAlgebraicRound({ mode: 'stored' }))), 'confirmed')
    const cut = buildAlgebraicRound({ mode: 'stored' })
    cut.arm(cut.round.probe).response = { kind: 'truncated' }
    assert.equal(reasonOf(settleBuilt(cut)), 'arm_truncated')
  })

  it('the deleted file stays out of both C60 migration ratchets', () => {
    const ev = readJson('scripts/evidence-view-pending.json') as { pending: string[] }
    assert.ok(!ev.pending.includes(ORACLE_FILE))
    const lossless = readJson('scripts/lossless-binding-pending.json') as Record<string, unknown>
    assert.ok(!JSON.stringify(lossless).includes(`"${ORACLE_FILE}"`))
  })
})
