/**
 * C60-1FILE-COMPUTE-EXPR: `compute_expr` fully on `EvidenceView`. Each evaluation seals its exchanges whole into one
 * view (`outcome_oracle_exchanges`, `legacy_host_window`): host order is strict completion order (`view.order`), so a
 * control, baseline or render concurrent with the arm it must precede rejects; an unsequenced or status-less exchange
 * is never ordered; response text is read only from a complete raw wire body (a cut / length-mismatched capture fails
 * closed as `input_over_cap`); the request codec body is the raw wire text, which wins over the folded `requestJson`
 * record. Rejecting FP pin: `tests/parity/corpus/r305-c60-compute-expr-straddle-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateComputeExprOracle,
  type ComputeExprInput,
  type ComputeExprStoredInput,
} from '../src/server/kernel/oracles/compute-expr.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-compute-expr-straddle-fp'
const REVIEW_ID = 'r305-c60-compute-expr-review-cut-replay-fp'
const ORACLE_FILE = 'src/server/kernel/oracles/compute-expr.ts'
type Input = ComputeExprInput | ComputeExprStoredInput
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly input: Input
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const readJson = (rel: string): unknown => JSON.parse(readFileSync(join(ROOT, rel), 'utf8'))
const corpus = readJson(`tests/parity/corpus/${CASE_ID}.json`) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly kernelPins: readonly Pin[]
}
const clone = <T>(v: T): T => structuredClone(v)
const pin = (id: string): Pin => {
  const p = corpus.kernelPins.find(x => x.id === id)
  assert.ok(p, `missing pin ${id}`)
  return p
}

describe('C60-1FILE-COMPUTE-EXPR compute_expr on EvidenceView (@kernel)', () => {
  it('the corpus case is a rejecting FP covering the oracle, with clean twins and every closed class', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes(ORACLE_FILE))
    const ids = corpus.kernelPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
    const tps = corpus.kernelPins.filter(p => p.side === 'tp')
    assert.ok(tps.length >= 3 && tps.every(p => p.expected.confirmed))
    const codes = new Set(
      corpus.kernelPins.filter(p => p.side === 'fp').map(p => p.expected.reasonCode),
    )
    for (const need of [
      'control_not_prior',
      'order_violation',
      'malformed_input',
      'input_over_cap',
      'control_operation_unobserved',
    ])
      assert.ok(codes.has(need), `missing FP class ${need}`)
  })

  for (const p of corpus.kernelPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateComputeExprOracle(clone(p.input))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode} (${v.reason})`)
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.rejectedBy, v.confirmed ? null : v.reasonCode)
      assert.ok(Object.isFrozen(v))
      assert.deepEqual(evaluateComputeExprOracle(clone(p.input)), v, `${p.id}: deterministic`)
    })
  }

  it('order is the strict completion order: an equal seq is concurrent, never prior', () => {
    const twin = clone(pin('c60-ce-same-exchange-clean-twin').input) as ComputeExprInput
    const ctl = twin.benignControl.exchange as { seq: number }
    ctl.seq = (twin.challengeB.exchange as { seq: number }).seq
    assert.equal(evaluateComputeExprOracle(twin).reasonCode, 'control_not_prior')
    ctl.seq = -5 // a negative completion seq is still a sequenced, strictly prior exchange
    assert.equal(evaluateComputeExprOracle(twin).reasonCode, 'confirmed')
  })

  it('a cut capture anywhere in a stored evaluation fails closed; the uncut twin confirms', () => {
    const twin = pin('c60-ce-stored-clean-twin').input as ComputeExprStoredInput
    assert.equal(evaluateComputeExprOracle(clone(twin)).reasonCode, 'confirmed')
    const cut = clone(twin)
    const ev = cut.challengeB!.evalExchange as { responseHeaders: Record<string, string> }
    ev.responseHeaders = { ...ev.responseHeaders, 'x-kovo-truncated': '1' }
    const v = evaluateComputeExprOracle(cut)
    assert.equal(v.reasonCode, 'input_over_cap')
    assert.equal(v.witnessExchangeId, cut.challengeB!.evalExchange.exchangeId)
  })

  // Independent R3-05 review pin: a cut / length-mismatched lower-tier replay never lifts the privileged-only veto.
  const review = readJson(`tests/parity/corpus/${REVIEW_ID}.json`) as typeof corpus
  it('the review case is a rejecting FP covering the oracle', () => {
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.ok(review.covers.files.includes(ORACLE_FILE))
    assert.ok(
      review.kernelPins.some(p => p.expected.reasonCode === 'privileged_actor_arithmetic_only'),
    )
  })
  for (const p of review.kernelPins) {
    it(`review ${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateComputeExprOracle(clone(p.input))
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode} (${v.reason})`)
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
    })
  }

  it('the file left both C60 migration ratchets', () => {
    const ev = readJson('scripts/evidence-view-pending.json') as { pending: string[] }
    assert.ok(!ev.pending.includes(ORACLE_FILE), 'compute-expr.ts is firewalled (not pending)')
    const lossless = readJson('scripts/lossless-binding-pending.json') as Record<string, unknown>
    assert.ok(
      !JSON.stringify(lossless).includes(`"${ORACLE_FILE}"`),
      'no legacy lossy reads remain',
    )
  })
})
