// @kernel
/**
 * Run 3 CWE-89 FP_P0 stream 1: `query_differential` rejects `operand_token_asymmetry` when the true and false arms carry
 * different word-token multisets (a token / trigram search ranks them apart without evaluating a predicate), and the
 * host `booleanPair` minter emits token-symmetric arms so a genuine boolean differential still confirms.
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
import { mintBooleanOperands } from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE = 'r305-qdiff-trigram-token-cardinality-fp'

interface QdiffPin {
  id: string
  side: 'fp' | 'tp'
  input: QueryDiffInput
  expected: { confirmed: boolean; reasonCode: string }
}
const corpus = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE}.json`), 'utf8'),
) as {
  id: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  qdiffPins: QdiffPin[]
}
const signature = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'pin-signatures', `${CASE}.json`), 'utf8'),
) as { id: string; signature: string }

const H = { 'content-type': 'application/json' }
const HIT = JSON.stringify({ items: [{ sku: 'A-100', name: 'Cordless drill' }], total: 1 })
const MISS = JSON.stringify({ items: [], total: 0 })
const arm = (exchangeId: string, seq: number, q: string, hit: boolean): QueryDiffExchange => ({
  exchangeId,
  seq,
  method: 'GET',
  pathAndQuery: `/api/v1/catalog/search?q=${encodeURIComponent(q)}`,
  status: 200,
  responseHeaders: H,
  responseBody: hit ? HIT : MISS,
})
/** A vulnerable endpoint: the predicate decides the result set; arms carry the minted pair values. */
function mintedRound(style: 'numeric' | 'single_quote' | 'double_quote', breakout = false) {
  const base = '7'
  const mint = (k: string) =>
    buildBooleanPairChallengeBase(base, {
      style,
      deterministicKey: k,
      ...(breakout ? { sqlBreakout: { closeParens: ')', commentTail: '--' } } : {}),
    })
  const [p1, p2] = [mint(`${style}-r1`), mint(`${style}-r2`)]
  return {
    pairs: [p1, p2],
    input: {
      vulnClass: 'sqli_boolean',
      baseline: arm('b1', 1, base, true),
      pair1: {
        trueStep: arm('t1', 2, p1.trueValue, true),
        falseStep: arm('f1', 3, p1.falseValue, false),
      },
      pair2: {
        trueStep: arm('t2', 5, p2.trueValue, true),
        falseStep: arm('f2', 4, p2.falseValue, false),
      },
    } satisfies QueryDiffInput,
  }
}
const sortedTokens = (s: string) => JSON.stringify(unicodeTokens(s).sort())

describe('query_differential operand token asymmetry (@kernel)', () => {
  it('corpus pin: legacy, cross-group and opaque-body FPs reject; the token-symmetric twin confirms', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes('src/server/kernel/oracles/query-differential.ts'))
    assert.equal(signature.id, CASE)
    assert.ok(
      corpus.qdiffPins.some(p => p.side === 'fp') && corpus.qdiffPins.some(p => p.side === 'tp'),
    )
    for (const p of corpus.qdiffPins) {
      const v = evaluateQueryDifferentialOracle(p.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode}`)
      assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
      assert.equal(v.rejectedBy, v.confirmed ? null : v.reasonCode)
    }
  })

  it('host-minted pairs are token-symmetric and confirm on a vulnerable differential (0 FN)', () => {
    for (const [style, breakout] of [
      ['numeric', false],
      ['single_quote', false],
      ['double_quote', false],
      ['single_quote', true],
    ] as const) {
      const { pairs, input } = mintedRound(style, breakout)
      for (const p of pairs) {
        assert.equal(sortedTokens(p.trueSuffix), sortedTokens(p.falseSuffix), `${style} tokens`)
        // Same operands in the same order; only the operator flips (no arithmetic, no repeated operand).
        assert.equal(p.trueSuffix.replace('>=', '='), p.falseSuffix)
        assert.equal(verifyHostBooleanPairShape(p).ok, true)
      }
      const v = evaluateQueryDifferentialOracle(input)
      assert.equal(v.confirmed, true, `${style}${breakout ? '+breakout' : ''}: ${v.reasonCode}`)
    }
  })

  it('a minted pair with an injected word on one arm only is rejected (single-token cardinality delta)', () => {
    const { input } = mintedRound('numeric')
    const padded = (e: QueryDiffExchange): QueryDiffExchange => ({
      ...e,
      pathAndQuery: `${e.pathAndQuery}%20extra`,
    })
    const v = evaluateQueryDifferentialOracle({
      ...input,
      pair2: { ...input.pair2, falseStep: padded(input.pair2.falseStep) },
    })
    assert.equal(v.reasonCode, 'operand_token_asymmetry')
    assert.equal(v.witnessExchangeId, 'f2')
  })

  it('legacy a=a / a=b and subtraction-shaped pairs are no longer valid host mints', () => {
    for (const sqlBreakout of [{ closeParens: ')' }, undefined]) {
      const p = buildBooleanPairChallengeBase('7', sqlBreakout ? { sqlBreakout } : {})
      const [a, b] = p.trueSuffix.match(/\d{3}/g) ?? []
      assert.ok(a && b && a > b)
      const pre = sqlBreakout ? '7)' : '7'
      for (const [t, f] of [
        [`${a}=${a}`, `${a}=${b}`],
        [`${a}>=${b}`, `${b}=${a}`],
        [`${b}>=${a}`, `${b}=${a}`],
        [`${a}<>${b}`, `${a}=${b}`],
        [`${a}>=${a}`, `${a}=${a}`],
        [`${b}=${a}-1`, `${a}=${b}-1`],
      ]) {
        const forged = { ...p, trueValue: `${pre} AND ${t}`, falseValue: `${pre} AND ${f}` }
        assert.equal(verifyHostBooleanPairShape(forged).ok, false, `${t} / ${f}`)
      }
    }
  })

  it('review pin: a token delta inside a JSON-in-string carrier or JSON body field rejects; its twin confirms', () => {
    const id = 'r305-qdiff-review-json-carrier-token-asymmetry-fp'
    const review = JSON.parse(
      readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${id}.json`), 'utf8'),
    ) as typeof corpus
    assert.equal(review.id, id)
    assert.equal(review.expected.confirmed, false)
    for (const p of review.qdiffPins) {
      const v = evaluateQueryDifferentialOracle(p.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode}`)
      assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
    }
  })

  it('review pin: a token delta in a GraphQL variables / form / multipart body envelope rejects; its twin confirms', () => {
    const id = 'r305-qdiff-review-body-envelope-token-asymmetry-fp'
    const review = JSON.parse(
      readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${id}.json`), 'utf8'),
    ) as typeof corpus
    assert.equal(review.id, id)
    assert.equal(review.expected.confirmed, false)
    assert.ok(review.qdiffPins.filter(p => p.side === 'fp').length >= 3)
    for (const p of review.qdiffPins) {
      const v = evaluateQueryDifferentialOracle(p.input)
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode}`)
      assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
    }
  })

  it('booleanOperands arms `a == bEqual` / `a == bUnequal` carry one word-token multiset', () => {
    for (const format of ['numeric', 'alphanumeric'] as const) {
      let n = 0
      const ops = mintBooleanOperands(new Set(), format, () => `h${(n += 1)}`)
      assert.equal(ops.bEqualValue, ops.aValue)
      assert.notEqual(ops.bUnequalValue, ops.aValue)
      assert.equal(
        sortedTokens(`${ops.aValue} == ${ops.bEqualValue}`),
        sortedTokens(`${ops.aValue} == ${ops.bUnequalValue}`),
        format,
      )
    }
  })

  it('operand_token_asymmetry is host-resuppliable (re-mint), never a refutation', () => {
    assert.equal(classifyKernelRejectCode('operand_token_asymmetry'), 'flash_suppliable')
    assert.equal(isKernelRefutation('operand_token_asymmetry'), false)
  })
})
