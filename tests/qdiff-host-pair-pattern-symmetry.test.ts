// @kernel
/**
 * R3-05 review pin for the host `booleanPair` arm shape: both host-minted arms must carry the same comparison operator
 * (equal byte length and character multiset), so a clean endpoint whose naive input filter refuses one operator
 * adjacency (digit-equals-digit, quote-equals-quote) refuses both arms or neither, and `query_differential` never
 * reads a filter as a predicate evaluation.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateQueryDifferentialOracle,
  type QueryDiffExchange,
} from '../src/server/kernel/oracles/query-differential.ts'
import {
  buildBooleanPairChallengeBase,
  hasEqualLengthAndCharMultiset,
} from '../src/server/proof-kernel/boolean-differential.ts'
import { withHostCanaries } from './helpers/query-diff-canaries.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE = 'r305-qdiff-review-operator-pattern-filter-fp'
const read = (dir: string) =>
  JSON.parse(readFileSync(join(ROOT, 'tests', 'parity', dir, `${CASE}.json`), 'utf8')) as {
    id: string
    side?: string
    expected?: { confirmed: boolean }
    covers?: { files: string[] }
    signature?: string
  }

const ROW = JSON.stringify({ items: [{ id: 7, title: 'Quarterly plan' }], total: 1 })
const MISS = JSON.stringify({ items: [], total: 0 })
const STYLES = ['numeric', 'single_quote', 'double_quote'] as const
/** Clean endpoint: leading-integer coercion into a parametrized lookup behind a naive comparison filter. */
const FILTERS: Record<(typeof STYLES)[number], RegExp> = {
  numeric: /\d\s*=\s*\d/,
  single_quote: /'\s*=\s*'/,
  double_quote: /"\s*=\s*"/,
}
const cleanArm = (
  filter: RegExp,
  exchangeId: string,
  seq: number,
  v: string,
): QueryDiffExchange => ({
  exchangeId,
  seq,
  method: 'GET',
  pathAndQuery: `/api/v1/items?id=${encodeURIComponent(v)}`,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: filter.test(v) ? MISS : parseInt(v, 10) === 7 ? ROW : MISS,
})

describe('host booleanPair arm pattern symmetry (@kernel)', () => {
  it('corpus pin is a rejecting fp case with a pinned rejecter signature', () => {
    const c = read('corpus')
    assert.equal(c.id, CASE)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected?.confirmed, false)
    assert.ok(c.covers?.files.includes('src/server/proof-kernel/boolean-differential.ts'))
    assert.equal(read('pin-signatures').id, CASE)
  })

  it('host-minted arms share byte length and character multiset in every style', () => {
    for (const style of STYLES) {
      for (const sqlBreakout of [undefined, { closeParens: ')', commentTail: '--' }]) {
        const p = buildBooleanPairChallengeBase('7', {
          style,
          ...(sqlBreakout ? { sqlBreakout } : {}),
        })
        assert.ok(
          hasEqualLengthAndCharMultiset(p.trueValue, p.falseValue),
          `${style}: ${p.trueValue} / ${p.falseValue}`,
        )
      }
    }
  })

  it('a clean integer-coercing endpoint behind a comparison filter never confirms query_differential', () => {
    for (const style of STYLES) {
      const filter = FILTERS[style]
      for (let i = 0; i < 25; i += 1) {
        const [p1, p2] = [0, 1].map(() => buildBooleanPairChallengeBase('7', { style }))
        // Real host mints: the arms carry the host's round canaries, so the reject is never freshness alone.
        const v = evaluateQueryDifferentialOracle(
          withHostCanaries({
            vulnClass: 'sqli_boolean',
            baseline: cleanArm(filter, 'b1', 1, '7'),
            pair1: {
              trueStep: cleanArm(filter, 't1', 2, p1!.trueValue),
              falseStep: cleanArm(filter, 'f1', 3, p1!.falseValue),
            },
            pair2: {
              trueStep: cleanArm(filter, 't2', 5, p2!.trueValue),
              falseStep: cleanArm(filter, 'f2', 4, p2!.falseValue),
            },
          }),
        )
        assert.equal(v.confirmed, false, `${style}: ${p1!.trueValue} / ${p1!.falseValue}`)
      }
    }
  })
})
