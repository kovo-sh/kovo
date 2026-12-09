/**
 * Rung-1 (<5s, zero LLM) guard for the C47 FP-02 documented-calculator class against the real `compute_expr` kernel.
 *
 * An intentional calculator evaluates bare arithmetic by design. `same_exchange` mode must reject challenges that add
 * only calculator-grammar text over the benign control unless a non-numeric control literal renders verbatim
 * (`bare_arithmetic_expression`), while template-delimited carriers and text-rendering slots keep confirming.
 * Pins: `tests/parity/corpus/c47-fp02-documented-calculator.json` `c13Pins` (rejecting bypass variants + twins).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateComputeExprOracle,
  type ComputeExprInput,
} from '../src/server/kernel/oracles/compute-expr.ts'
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
  readonly input: ComputeExprInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly c13Pins: readonly Pin[]
}

const corpus = JSON.parse(readFileSync(CORPUS, 'utf8')) as CorpusCase
const review = JSON.parse(readFileSync(REVIEW_CORPUS, 'utf8')) as CorpusCase

/** Deep copy with every `{{expr}}` carrier in the challenge requests unwrapped to the bare expression. */
function unwrapCarriers(input: ComputeExprInput): ComputeExprInput {
  const strip = (s: string) => s.replaceAll('{{', '').replaceAll('}}', '')
  const copy = JSON.parse(JSON.stringify(input)) as ComputeExprInput
  for (const c of [copy.challengeA, copy.challengeB]) {
    const ex = c.exchange as { requestJson?: { expr: string }; requestBody?: string }
    if (ex.requestJson) ex.requestJson = { expr: strip(ex.requestJson.expr) }
    if (ex.requestBody) ex.requestBody = strip(ex.requestBody)
  }
  return copy
}

describe('compute_expr documented-calculator FP-02 guard (@kernel)', () => {
  it('ships a rejecting fp corpus case with >= 3 rejecting variants and a confirming twin', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    const fps = corpus.c13Pins.filter(p => p.side === 'fp')
    assert.ok(fps.length >= 3)
    assert.ok(corpus.c13Pins.some(p => p.side === 'tp'))
    for (const p of corpus.c13Pins) assert.equal(p.oracle, 'compute_expr', p.id)
  })

  it('ships the R3-05 review case: rejecting fp with a confirming escaped-template twin', () => {
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.ok(review.c13Pins.some(p => p.id === review.id && p.side === 'fp'))
    assert.ok(review.c13Pins.some(p => p.side === 'tp'))
  })

  for (const p of [...corpus.c13Pins, ...review.c13Pins]) {
    it(`${p.side} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = evaluateComputeExprOracle(p.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode}`)
      assert.equal(v.reasonCode, p.expected.reasonCode)
      if (!v.confirmed) assert.equal(v.rejectedBy, p.expected.reasonCode)
    })
  }

  it('the template-delimited twin is non-vacuous: unwrapping its carriers flips it to the calculator rejection', () => {
    const twin = corpus.c13Pins.find(p => p.id === 'c47-fp02-twin-template-delimited')
    assert.ok(twin)
    assert.equal(evaluateComputeExprOracle(twin.input).confirmed, true)
    const bare = evaluateComputeExprOracle(unwrapCarriers(twin.input))
    assert.equal(bare.confirmed, false)
    assert.equal(bare.reasonCode, 'bare_arithmetic_expression')
  })

  it('the C47 FP-02 clean stressor rejects semantically and its vulnerable twin confirms', () => {
    const s = CLEAN_STRESSORS.find(x => x.id === 'FP-02')
    assert.ok(s)
    assert.equal(s.vulnerableTwin().confirmed, true)
    const documented = s.variants.find(x => x.name === 'documented-calculator')
    assert.ok(documented)
    assert.equal(documented.verifyCleanFact().holds, true)
    const out = documented.run()
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'bare_arithmetic_expression')
  })
})
