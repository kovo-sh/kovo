// @kernel
/**
 * DISTILLED-V4-BOOLEAN-DIFF-QUOTE-FRAME: a quoted host `booleanPair` minted with an explicit comment-free breakout
 * (`sqlBreakout.commentTail: ''`) is quote-balanced — the last operand leaves its closing quote to the query's own
 * trailing quote — and keeps every arm-symmetry invariant (byte length, character / token / trigram multiset, operator
 * pattern). A clean twin never confirms; forged quote-parity or operator-asymmetric arms fail the host shape check and
 * the oracle (pinned by `r305-distilled-v4-quote-frame-asymmetry-fp`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { unicodeTokens } from '../src/server/core/text/unicode-tokens.ts'
import {
  evaluateQueryDifferentialOracle,
  type QueryDiffExchange,
  type QueryDiffInput,
} from '../src/server/kernel/oracles/query-differential.ts'
import {
  buildBooleanPairChallengeBase,
  verifyHostBooleanPairShape,
} from '../src/server/proof-kernel/boolean-differential.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE = 'r305-distilled-v4-quote-frame-asymmetry-fp'
const readPin = <T>(dir: string) =>
  JSON.parse(readFileSync(join(ROOT, 'tests', 'parity', dir, `${CASE}.json`), 'utf8')) as T

const QUOTED = [
  ['single_quote', "'"],
  ['double_quote', '"'],
] as const
const ROW = JSON.stringify({ items: [{ id: 7, title: 'Quarterly plan' }], total: 1 })
const MISS = JSON.stringify({ items: [], total: 0 })
const count = (s: string, ch: string) => s.split(ch).length - 1
/** Clean twin: leading-integer coercion behind a quote-parity input check; never evaluates a predicate. */
const cleanBody = (v: string, q: string) =>
  count(v, q) % 2 === 0 && parseInt(v, 10) === 7 ? ROW : MISS
const arm = (exchangeId: string, seq: number, v: string, body: string): QueryDiffExchange => ({
  exchangeId,
  seq,
  method: 'GET',
  pathAndQuery: `/api/v1/notes?q=${encodeURIComponent(v)}`,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: body,
})
const grams = (v: string) =>
  JSON.stringify(
    [...v]
      .map((_, i) => v.slice(i, i + 3))
      .filter(g => g.length === 3)
      .sort(),
  )
const mint = (style: 'single_quote' | 'double_quote', castType?: string, key?: string) =>
  buildBooleanPairChallengeBase('7', {
    style,
    ...(key ? { deterministicKey: key } : {}),
    sqlBreakout: { commentTail: '', ...(castType ? { castType } : {}) },
  })
type Pair = ReturnType<typeof mint>
const round = (
  p1: Pair,
  p2: Pair,
  body: (v: string, truth: boolean | null) => string,
): QueryDiffInput => ({
  vulnClass: 'sqli_boolean',
  baseline: arm('b1', 1, '7', body('7', null)),
  pair1: {
    trueStep: arm('t1', 2, p1.trueValue, body(p1.trueValue, true)),
    falseStep: arm('f1', 3, p1.falseValue, body(p1.falseValue, false)),
  },
  pair2: {
    trueStep: arm('t2', 5, p2.trueValue, body(p2.trueValue, true)),
    falseStep: arm('f2', 4, p2.falseValue, body(p2.falseValue, false)),
  },
})

describe('distilled v4 boolean-differential comment-free quote-balanced frame (@kernel)', () => {
  it('mints quote-balanced, comment-free, pattern-symmetric arms that pass the host shape check', () => {
    for (const [style, q] of QUOTED) {
      for (const castType of [undefined, 'text']) {
        for (let i = 0; i < 30; i += 1) {
          const p = mint(style, castType)
          const [t, f] = [p.trueValue, p.falseValue]
          assert.deepEqual(verifyHostBooleanPairShape(p), { ok: true })
          assert.deepEqual(p.sqlBreakout, { commentTail: '', ...(castType ? { castType } : {}) })
          for (const sfx of [p.trueSuffix, p.falseSuffix]) {
            assert.doesNotMatch(sfx, /--|#|\/\*|[<>]/)
            // The suffix closes the base literal and reopens the last operand: inside `q…q` the query balances.
            assert.equal(count(`${q}7${sfx}${q}`, q) % 2, 0)
            assert.ok(sfx.startsWith(`${q}${castType ? `::${castType}` : ''} AND ${q}`))
            assert.ok(!sfx.endsWith(q))
            assert.equal(sfx.split('=').length, 3)
            assert.equal(sfx.split(' AND ').length, 3)
          }
          assert.equal(t.length, f.length)
          assert.equal([...t].sort().join(''), [...f].sort().join(''))
          assert.equal(
            JSON.stringify(unicodeTokens(t).sort()),
            JSON.stringify(unicodeTokens(f).sort()),
          )
          assert.equal(grams(t), grams(f), `${style}: 3-gram multiset`)
          const ops = (v: string) => v.match(/\d{4}/g)
          const [a, , b] = ops(p.trueSuffix) ?? []
          assert.deepEqual(ops(p.trueSuffix), [a, a, b, b])
          assert.deepEqual(ops(p.falseSuffix), [a, b, b, a])
        }
      }
    }
  })

  it('default quoted frames and comment-tailed breakouts are unchanged', () => {
    const plain = buildBooleanPairChallengeBase('7', {
      style: 'single_quote',
      deterministicKey: 'k',
    })
    assert.ok(plain.trueSuffix.endsWith("'--"))
    const tailed = buildBooleanPairChallengeBase('7', {
      style: 'single_quote',
      deterministicKey: 'k',
      sqlBreakout: { castType: 'int', closeParens: ')', commentTail: '--' },
    })
    assert.match(tailed.trueSuffix, /^'::int\) AND \d{4}=\d{4} AND \d{4}=\d{4}--$/)
  })

  it('a comment-free quoted frame with a closed paren cannot rebalance and fails closed', () => {
    for (const [style] of QUOTED) {
      assert.throws(
        () =>
          buildBooleanPairChallengeBase('7', {
            style,
            sqlBreakout: { commentTail: '', closeParens: ')' },
          }),
        /valid SQL breakout framing/,
      )
      const p = mint(style, undefined, 'k')
      assert.equal(
        verifyHostBooleanPairShape({ ...p, sqlBreakout: { commentTail: '', closeParens: ')' } }).ok,
        false,
      )
    }
  })

  it('TP: a vulnerable quoted predicate confirms on the quote-balanced pair', () => {
    for (const [style] of QUOTED) {
      const v = evaluateQueryDifferentialOracle(
        round(mint(style, undefined, 'r1'), mint(style, undefined, 'r2'), (_, truth) =>
          truth === false ? MISS : ROW,
        ),
      )
      assert.equal(v.confirmed, true, v.reasonCode)
    }
  })

  it('clean twin: quote-parity-checked coercing endpoint never confirms (0 FP)', () => {
    for (const [style, q] of QUOTED) {
      for (let i = 0; i < 25; i += 1) {
        const v = evaluateQueryDifferentialOracle(
          round(mint(style), mint(style), val => cleanBody(val, q)),
        )
        assert.equal(v.confirmed, false, v.reasonCode)
      }
    }
  })

  it('forged unbalanced-quote and operator-asymmetric arms fail the host shape check', () => {
    for (const [style, q] of QUOTED) {
      const p = mint(style, undefined, 'k')
      const unbalanced = { ...p, falseValue: `${p.falseValue}${q}--` }
      const reclosed = { ...p, trueValue: `${p.trueValue}${q}`, falseValue: `${p.falseValue}${q}` }
      const opAsym = { ...p, falseValue: p.falseValue.replace(`${q}=${q}`, `${q}>${q}`) }
      for (const forged of [unbalanced, reclosed, opAsym])
        assert.equal(verifyHostBooleanPairShape(forged).ok, false)
    }
  })

  it('corpus pin: quote-parity asymmetric arms on the clean twin are rejected with a pinned signature', () => {
    const c = readPin<{
      id: string
      side: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
      qdiffPins: {
        id: string
        input: QueryDiffInput
        expected: { confirmed: boolean; reasonCode: string }
      }[]
    }>('corpus')
    assert.equal(c.id, CASE)
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.covers.files.includes('src/server/proof-kernel/boolean-differential.ts'))
    assert.equal(readPin<{ id: string }>('pin-signatures').id, CASE)
    for (const p of c.qdiffPins) {
      const v = evaluateQueryDifferentialOracle(p.input)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
      assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
    }
  })
})
