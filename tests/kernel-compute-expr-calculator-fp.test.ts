/**
 * Rung-1 (<5s, zero LLM) guard for the C47 FP-02 documented-calculator class against the `compute_expr` kernel: the
 * sealed `algebraic_eval` round (`kernel/causal/adapters/algebraic-eval-adapter.ts`, P2-2D-4a1).
 *
 * An intentional calculator evaluates bare arithmetic by design. A round confirms only when the challenge wrapper adds
 * code syntax AND the host-replayed bare separator twin (`a*b` alone in the slot) is NOT evaluated: a calculator that
 * evaluates the twin (`separator_twin_evaluated`) or a calculator-grammar wrapper (`adds_no_code_syntax`) rejects,
 * while a template-delimited carrier the bare twin does not evaluate confirms.
 * Pins: `tests/parity/corpus/c47-fp02-documented-calculator.json` and the R3-05 review case `c13Pins`, recorded by the
 * deleted legacy oracle (3-4 digit factors, no host twins): each replays as a rejection.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildAlgebraicRound,
  reasonOf,
  replayLegacyComputeExprPin,
  setText,
  settleBuilt,
} from './helpers/algebraic-eval-round-kit.ts'
import { CLEAN_STRESSORS } from './helpers/quirk-kit/clean-stressors.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS = join(ROOT, 'tests', 'parity', 'corpus', 'c47-fp02-documented-calculator.json')
/** R3-05 review pin: JSON-escaped whitespace (`\n`, `\t`, `\r\n`, `\u00a0`) in a raw plane is not code syntax. */
const REVIEW_CORPUS = join(
  ROOT,
  'tests',
  'parity',
  'corpus',
  'r305-fp02-calculator-json-escaped-whitespace.json',
)

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly input: unknown
}
interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly c13Pins: readonly Pin[]
}

const corpus = JSON.parse(readFileSync(CORPUS, 'utf8')) as CorpusCase
const review = JSON.parse(readFileSync(REVIEW_CORPUS, 'utf8')) as CorpusCase

describe('compute_expr documented-calculator FP-02 guard (@kernel)', () => {
  it('ships rejecting fp corpus cases with >= 3 rejecting variants', () => {
    for (const c of [corpus, review]) {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      for (const p of c.c13Pins) assert.equal(p.oracle, 'compute_expr', p.id)
    }
    assert.ok(corpus.c13Pins.filter(p => p.side === 'fp').length >= 3)
    assert.ok(review.c13Pins.some(p => p.id === review.id && p.side === 'fp'))
  })

  for (const p of [...corpus.c13Pins, ...review.c13Pins]) {
    it(`${p.side} ${p.id}: the recorded legacy pin replays as a rejection`, () => {
      const r = replayLegacyComputeExprPin(p.input)
      assert.equal(r.ok, false, `${p.id}: ${reasonOf(r)}`)
      assert.deepEqual(replayLegacyComputeExprPin(p.input), r, 'deterministic')
    })
  }

  it('a template-delimited carrier confirms; the same calculator evaluating its bare twin rejects', () => {
    assert.equal(reasonOf(settleBuilt(buildAlgebraicRound())), 'confirmed')
    const calc = buildAlgebraicRound()
    calc.round.challenges.forEach((c, k) => {
      const twin = c.separatorTwin
      assert.ok(twin.kind === 'observed' && twin.delivery.kind === 'same_exchange')
      setText(calc.arm(twin.delivery.arm), `<p>${calc.answers[k]}</p>`)
    })
    assert.equal(reasonOf(settleBuilt(calc)), 'separator_twin_evaluated')
  })

  it('a calculator-grammar wrapper adds no code syntax; a bare expression has no interior operands', () => {
    const paren = buildAlgebraicRound({ prefix: '(', suffix: ')' })
    assert.equal(reasonOf(settleBuilt(paren)), 'adds_no_code_syntax')
    const bare = buildAlgebraicRound({ prefix: '', suffix: '' })
    assert.equal(reasonOf(settleBuilt(bare)), 'operand_not_interior')
  })

  it('the C47 FP-02 clean stressor rejects semantically and its vulnerable twin confirms', () => {
    const s = CLEAN_STRESSORS.find(x => x.id === 'FP-02')
    assert.ok(s)
    assert.equal(s.vulnerableTwin().confirmed, true)
    for (const [name, code] of [
      ['documented-calculator', 'separator_twin_evaluated'],
      ['calculator-grammar-wrapper', 'adds_no_code_syntax'],
    ] as const) {
      const v: (typeof s.variants)[number] | undefined = s.variants.find(x => x.name === name)
      assert.ok(v, name)
      assert.equal(v.verifyCleanFact().holds, true)
      const out = v.run()
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, code)
    }
  })
})
