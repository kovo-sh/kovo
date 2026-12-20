/**
 * Unicode tokens + drift-masked differentials (C51 W0): the three adversarial clean-twin pins.
 *
 * (a) swapped token order is a real difference, (b) equal-length CJK / Arabic bodies never score 1.0 or look like an
 * SPA catch-all, (c) a per-minute localized clock that ticks during a run is drift, never a differential. Each FP pin
 * has a confirming twin, run against the real kernel primitive (`query-differential.ts`) and the core consumers.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { responseSimilarity } from '../src/server/core/text/response-similarity.ts'
import {
  alignTokenSequences,
  deriveRepeatDrift,
  RESPONSE_DIFF_MAX_TOKENS,
  tokenSequenceSimilarity,
  unexplainedDrift,
  unicodeTokens,
} from '../src/server/core/text/unicode-tokens.ts'
import {
  evaluateQueryDifferentialOracle,
  type QueryDiffExchange,
  type QueryDiffInput,
} from '../src/server/kernel/oracles/query-differential.ts'
import { nestedArmSeq } from './helpers/query-diff-send-order.ts'

const HTML = { 'content-type': 'text/html; charset=utf-8' }
const JSON_H = { 'content-type': 'application/json' }
/** Arm marker `t1` / `f1` -> `p1.q1` / `q1.p1`: fresh per arm, one word-token multiset per pair. */
const armMarker = (arm: string): string => {
  const m = /^([tf])(\d)$/.exec(arm)
  return !m ? arm : m[1] === 't' ? `p${m[2]}.q${m[2]}` : `q${m[2]}.p${m[2]}`
}
const qx = (exchangeId: string, responseBody: string, html = false): QueryDiffExchange => ({
  exchangeId,
  seq: nestedArmSeq(exchangeId),
  method: 'GET',
  pathAndQuery: `/api/v1/catalog/items?id=7&kovo_arm=${armMarker(exchangeId)}`,
  status: 200,
  responseHeaders: html ? HTML : JSON_H,
  responseBody,
})
/** Bodies in send order: baseline, true-1, false-1, true-2, false-2. */
const qd = (
  bodies: readonly [string, string, string, string, string],
  html = false,
): QueryDiffInput => {
  const [b, t1, f1, t2, f2] = bodies
  return {
    vulnClass: 'sqli_boolean',
    baseline: qx('base', b, html),
    pair1: { trueStep: qx('t1', t1, html), falseStep: qx('f1', f1, html) },
    pair2: { trueStep: qx('t2', t2, html), falseStep: qx('f2', f2, html) },
  }
}
const qdCode = (bodies: Parameters<typeof qd>[0], html = false): string =>
  evaluateQueryDifferentialOracle(qd(bodies, html)).reasonCode

describe('unicode tokenizer', () => {
  it('segments spaced scripts by Letter/Number runs and unspaced scripts by Script_Extensions bigrams (NFC, locale-free)', () => {
    assert.deepEqual(unicodeTokens('Hello, World-42'), ['hello', 'world', '42'])
    assert.deepEqual(unicodeTokens('東京タワー'), ['東京', '京タ', 'タワ', 'ワー'])
    assert.deepEqual(unicodeTokens('14時03分'), ['14', '時', '03', '分'])
    assert.deepEqual(unicodeTokens('ภาษาไทย'), ['ภา', 'าษ', 'ษา', 'าไ', 'ไท', 'ทย'])
    assert.deepEqual(unicodeTokens('قبول رفضا'), ['قبول', 'رفضا'])
    assert.deepEqual(unicodeTokens('नमस्ते'), ['नमस्ते'], 'combining marks extend the run')
    assert.deepEqual(unicodeTokens('Café'), unicodeTokens('Café'), 'NFC folds decomposed forms')
    assert.deepEqual(unicodeTokens('。、!?  '), [])
  })

  it('bounds alignment by the registered ceiling and reports the order-aware fallback', () => {
    const words = (n: number, p: string): string[] =>
      Array.from({ length: n }, (_, i) => `${p}${i}`)
    assert.equal(
      alignTokenSequences(
        words(RESPONSE_DIFF_MAX_TOKENS, 'a'),
        words(RESPONSE_DIFF_MAX_TOKENS, 'b'),
      ).kind,
      'aligned',
    )
    const over = alignTokenSequences(words(RESPONSE_DIFF_MAX_TOKENS + 1, 'a'), words(3, 'b'))
    assert.equal(over.kind, 'over_ceiling')
    const shell = words(RESPONSE_DIFF_MAX_TOKENS * 2, 's')
    const fallback = tokenSequenceSimilarity(
      [...words(RESPONSE_DIFF_MAX_TOKENS + 1, 'a'), 'blue', 'red'],
      [...words(RESPONSE_DIFF_MAX_TOKENS + 1, 'b'), 'red', 'blue'],
    )
    assert.equal(fallback.truncated, true)
    assert.ok(fallback.similarity < 1)
    assert.deepEqual(tokenSequenceSimilarity(shell, shell), { similarity: 1, truncated: false })
  })
})

describe('(a) swapped token order is a real difference', () => {
  it('core similarity does not score "blue red" vs "red blue" (bare or HTML-wrapped) as identical', () => {
    assert.ok(responseSimilarity('blue red', 'red blue') < 1)
    assert.ok(responseSimilarity('<p>blue red</p>', '<p>red blue</p>') < 1)
  })

  it('query_differential: a reordered true arm is not baseline-equivalent (FP pin); an order-only false arm diverges (twin)', () => {
    // A bag-of-words fingerprint would call the reordered true arm equivalent and the arms divergent.
    assert.equal(
      qdCode(['blue red', 'red blue', 'green', 'red blue', 'green'], true),
      'true_not_baseline_equivalent',
    )
    assert.equal(
      qdCode(['blue red', 'blue red', 'red blue', 'blue red', 'red blue'], true),
      'confirmed',
    )
  })
})

describe('(b) equal-length CJK / Arabic bodies never score 1.0', () => {
  it('core similarity: no ASCII-only empty-token / equal-length fallback', () => {
    assert.equal(responseSimilarity('東京', '大阪'), 0)
    assert.equal(responseSimilarity('قبول', 'رفضا'), 0)
    assert.equal(
      responseSimilarity('!!!', '???'),
      0,
      'token-free bodies match only when byte-identical',
    )
    assert.equal(responseSimilarity('!!!', '!!!'), 1)
  })

  it('core similarity never scores distinct equal-length CJK / Arabic HTML bodies as identical', () => {
    for (const [a, b] of [
      ['<p>東京</p>', '<p>大阪</p>'],
      ['<p>قبول</p>', '<p>رفضا</p>'],
    ] as const) {
      const similarity = responseSimilarity(a, b)
      assert.ok(similarity < 1, `${similarity}`)
    }
    assert.equal(responseSimilarity('<p>東京</p>', '<p>東京</p>'), 1, 'twin')
  })

  it('query_differential sees CJK / Arabic deltas (twins confirm, a lone CJK swap of baseline is rejected)', () => {
    assert.equal(qdCode(['東京', '東京', '大阪', '東京', '大阪'], true), 'confirmed')
    assert.equal(qdCode(['قبول', 'قبول', 'رفضا', 'قبول', 'رفضا'], true), 'confirmed')
    assert.equal(
      qdCode(['東京', '大阪', '名古屋', '大阪', '名古屋'], true),
      'true_not_baseline_equivalent',
    )
  })
})

describe('(c) per-minute localized clock drift (14時03分 -> 14時04分) is never a differential', () => {
  const page = (clock: string, row = '在庫あり') =>
    `<main><p>${row}</p><footer>更新 ${clock}</footer></main>`

  it('core drift slots explain a later tick of the same clock and nothing wider', () => {
    const drift = deriveRepeatDrift([
      unicodeTokens(page('14時03分')),
      unicodeTokens(page('14時04分')),
    ])
    assert.equal(drift.kind, 'derived')
    if (drift.kind !== 'derived') return
    const later = unexplainedDrift(drift.reference, {
      tokens: unicodeTokens(page('14時05分')),
      slots: [],
    })
    assert.deepEqual(later, { kind: 'compared', unexplained: [], evidence: [] })
    const wider = unexplainedDrift(drift.reference, {
      tokens: unicodeTokens(page('14時05分 追加 注記')),
      slots: [],
    })
    assert.equal(wider.kind === 'compared' && wider.unexplained.length > 0, true)
    const lone = deriveRepeatDrift([unicodeTokens(page('14時03分'))])
    assert.equal(
      lone.kind === 'derived' && lone.reference.slots.length,
      0,
      'one read never explains a difference',
    )
  })

  it('query_differential: a ticking clock in text or JSON is volatile-only (FP pins); a real delta confirms (twins)', () => {
    const json = (clock: string, items: unknown[] = [7]) =>
      JSON.stringify({ items, updated: clock })
    // Send order base, t1, f1, t2, f2 with the minute ticking after t1 and after t2.
    const clocks = ['14時03分', '14時03分', '14時04分', '14時04分', '14時05分'] as const
    const jsonArms = clocks.map(c => json(c)) as [string, string, string, string, string]
    const textArms = clocks.map(c => page(c)) as [string, string, string, string, string]
    assert.equal(qdCode(jsonArms), 'volatile_only_divergence')
    assert.equal(qdCode(textArms, true), 'volatile_only_divergence')
    const jsonTwin = clocks.map((c, i) => json(c, i === 2 || i === 4 ? [] : [7])) as typeof jsonArms
    const textTwin = clocks.map((c, i) =>
      page(c, i === 2 || i === 4 ? '在庫なし' : '在庫あり'),
    ) as typeof textArms
    assert.equal(qdCode(jsonTwin), 'confirmed')
    assert.equal(qdCode(textTwin, true), 'confirmed')
    // An earlier baseline minute sits in the slot where the true arms drifted: explained, still rejected.
    const earlyBase = ['14時02分', ...clocks.slice(1)].map(c => page(c)) as typeof textArms
    assert.equal(qdCode(earlyBase, true), 'volatile_only_divergence')
    // The baseline is a lone read: when the true arms never drift, its tick is unexplained -> rejected, never confirmed.
    const still = page('14時03分')
    const gone = page('14時03分', '在庫なし')
    assert.equal(
      qdCode([page('14時02分'), still, gone, still, gone], true),
      'true_not_baseline_equivalent',
    )
  })
})
