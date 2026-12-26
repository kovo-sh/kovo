// @kernel
/**
 * The algebraic laws of the KIS replay path and the confirmation kernel (`scripts/lib/algebraic-laws/*.law.mts`), each on
 * seeded cases: replay idempotence, foreign-fork invariance, codec round trip and clean-twin monotonicity ($0, no model).
 *
 *   node --test tests/kernel-prop/kis-algebraic-laws.test.ts
 *   node tests/kernel-prop/kis-algebraic-laws.test.ts --seed 0x5eed2026 [--law <id>] [--case <n>]
 *   KOVO_ALGEBRAIC_SOAK=1 KOVO_PROP_SEED=20261225 node --test tests/kernel-prop/kis-algebraic-laws.test.ts
 */
import assert from 'node:assert/strict'
import { relative } from 'node:path'
import { describe, it } from 'node:test'
import { parseArgs } from 'node:util'
import {
  holds,
  violated,
  type AlgebraicLaw,
  type LawCase,
} from '../../scripts/lib/algebraic-laws/law.mts'
import {
  discoverLaws,
  renderCounterexample,
  runLaw,
} from '../../scripts/lib/algebraic-laws/runner.mts'
import { parsePrngSeed } from '../../scripts/lib/seeded-rng.mts'

const SUITE = relative(process.cwd(), import.meta.filename)
const { values } = parseArgs({
  options: { seed: { type: 'string' }, law: { type: 'string' }, case: { type: 'string' } },
})
const SEED = parsePrngSeed(values.seed ?? process.env.KOVO_PROP_SEED ?? '0x5eed2026')
const CASES_PER_LAW = process.env.KOVO_ALGEBRAIC_SOAK === '1' ? 3_200 : 160
const range = (n: number): readonly number[] => Array.from({ length: n }, (_, i) => i)
const INDEXES = values.case === undefined ? range(CASES_PER_LAW) : [Number(values.case)]

const laws = await discoverLaws()
const selected = laws.filter(l => values.law === undefined || l.id === values.law)
assert.ok(selected.length > 0, `unknown law ${values.law}`)

describe('KIS algebraic laws', () => {
  it('discovers the four core laws', () => {
    assert.deepEqual(
      laws.map(l => l.id),
      [
        'clean-twin-monotonicity',
        'codec-multivalue-roundtrip',
        'foreign-fork-invariance',
        'replay-idempotence',
      ],
    )
  })

  for (const law of selected) {
    it(`${law.id}: ${law.statement}`, () => {
      const r = runLaw(SUITE, law, SEED, INDEXES)
      assert.ok(
        r.counterexample === null,
        r.counterexample === null ? '' : renderCounterexample(law, r.counterexample),
      )
      assert.equal(r.cases, INDEXES.length)
      if (values.case === undefined)
        for (const s of law.strata)
          assert.ok((r.strata.get(s) ?? 0) > 0, `${law.id} never exercised '${s}'`)
    })
    it(`${law.id}: a broken seam is refuted and shrinks deterministically`, () => {
      const run = () =>
        runLaw(SUITE, law, SEED, range(CASES_PER_LAW), law.brokenSeam).counterexample
      const found = run()
      assert.ok(found, 'the law cannot tell a broken seam from a sound one')
      assert.notEqual(found.code, 'threw', found.detail)
      assert.ok(found.parts.length <= 2, renderCounterexample(law, found))
      assert.deepEqual(run(), found)
    })
  }
})

describe('law runner', () => {
  /** Broken exactly when parts 2 and 5 are both kept. */
  const toy = (judge: LawCase['judge']): AlgebraicLaw => {
    const draw = (): LawCase => ({ base: 'toy', parts: [...'abcdefgh'], judge })
    return { id: 'toy', statement: 'toy', strata: ['ok'], draw, brokenSeam: draw }
  }
  const seed = parsePrngSeed('0x2a')

  it('shrinks to the 1-minimal parts and prints a one-case repro', () => {
    const law = toy(k => (k.includes(2) && k.includes(5) ? violated('pair', 'c+f') : holds('ok')))
    const r = runLaw(SUITE, law, seed, [7])
    assert.deepEqual(r.counterexample?.parts, ['c', 'f'])
    assert.match(r.counterexample.repro, /--seed 0x0000002a --law toy --case 7$/)
  })

  it('keeps the violated equation while shrinking', () => {
    const law = toy(k => (k.length < 4 ? violated('short', '') : violated('long', '')))
    const r = runLaw(SUITE, law, seed, [0])
    assert.deepEqual([r.counterexample?.code, r.counterexample?.parts.length], ['long', 4])
  })

  it('counts a throw as a violation, never as a law that held', () => {
    const law = toy(() => {
      throw new TypeError('boom')
    })
    const r = runLaw(SUITE, law, seed, [0])
    assert.deepEqual([r.counterexample?.code, r.counterexample?.parts], ['threw', []])
  })
})
