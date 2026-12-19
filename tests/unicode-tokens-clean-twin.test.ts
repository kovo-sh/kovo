/**
 * Unicode tokens + drift-masked differentials (C51 W0): the three adversarial clean-twin pins.
 *
 * (a) swapped token order is a real difference, (b) equal-length CJK / Arabic bodies never score 1.0 or look like an
 * SPA catch-all, (c) a per-minute localized clock that ticks during a run is drift, never a differential — unless
 * the reads are batched (not interleaved), which fails closed. Each FP pin has a confirming twin, run against the
 * real kernel primitives (`structural-diff.ts`, `query-differential.ts`) and the core consumers.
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
import {
  assessStructuralDifferential,
  type StructuralRead,
} from '../src/server/kernel/support/structural-diff.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealOfflineSnapshotForTests } from '../src/server/kernel/evidence-view/seal.ts'
import type { EvidenceView } from '../src/server/kernel/evidence-view/types.ts'
import { nestedArmSeq } from './helpers/query-diff-send-order.ts'

type Arm = StructuralRead['arm']
/** C60: an offline sealed snapshot of differential reads (send order = position; each body a whole raw-wire response). */
const sealedReads = (
  arms: ReadonlyArray<readonly ['control' | 'variant', string]>,
): readonly [EvidenceView, StructuralRead[]] => {
  const epoch = { id: 'structural-reads' }
  const view = sealOfflineSnapshotForTests(
    arms.map(([, text], i) => ({
      exchangeId: `read-${i}`,
      epoch,
      seq: i + 1,
      sent: null,
      done: null,
      target: '/',
      status: 200,
      responseBody: {
        kind: 'raw_wire',
        text,
        wireBytes: Buffer.byteLength(text),
        declaredBytes: null,
        captureTruncated: false,
      },
    })),
  )
  return [
    view,
    arms.map(([arm], i) => ({ arm, ref: view.ref(`read-${i}`) as AttestedExchangeRef })),
  ]
}
const reads = (...arms: ReadonlyArray<readonly [Arm, string]>) => sealedReads(arms)
/** The live `verify-claims.ts::evaluateStructuralDiffClaim` verdict with default thresholds (minDelta 1, maxSimilarity 1). */
const structural = (rs: ReturnType<typeof reads>) => {
  const sd = assessStructuralDifferential(...rs)
  const passed =
    sd.kind === 'compared' && !sd.normalizedEqual && sd.delta.length >= 1 && sd.similarity < 1
  return { passed, outcome: sd.kind, deltaCount: sd.kind === 'compared' ? sd.delta.length : 0 }
}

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

  it('structural differential: the swap confirms (twin), a same-order arm pair does not (FP pin)', () => {
    const swapped = structural(
      reads(
        ['control', 'blue red'],
        ['variant', 'red blue'],
        ['variant', 'red blue'],
        ['control', 'blue red'],
      ),
    )
    assert.equal(swapped.passed, true)
    assert.ok(swapped.deltaCount > 0)
    const same = structural(
      reads(
        ['control', 'blue red'],
        ['variant', 'blue red'],
        ['variant', 'blue red'],
        ['control', 'blue red'],
      ),
    )
    assert.equal(same.passed, false)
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

  it('kernel comparisons see CJK / Arabic deltas (twins confirm, a lone CJK swap of baseline is rejected)', () => {
    const sd = assessStructuralDifferential(
      ...reads(['control', '東京'], ['variant', '大阪'], ['variant', '大阪'], ['control', '東京']),
    )
    assert.equal(sd.kind === 'compared' && !sd.normalizedEqual && sd.similarity < 1, true)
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

  it('structural: every tick position in an ABBA run is drift (FP pins); batched and ABAB reads fail closed', () => {
    const [m3, m4] = [page('14時03分'), page('14時04分')]
    // c v v c with the minute ticking after each of the three read positions.
    const ticks: ReadonlyArray<readonly [Arm, string]>[] = [
      [
        ['control', m3],
        ['variant', m4],
        ['variant', m4],
        ['control', m4],
      ],
      [
        ['control', m3],
        ['variant', m3],
        ['variant', m4],
        ['control', m4],
      ],
      [
        ['control', m3],
        ['variant', m3],
        ['variant', m3],
        ['control', m4],
      ],
    ]
    for (const seq of ticks) {
      const res = structural(reads(...seq))
      assert.equal(res.outcome, 'compared')
      assert.equal(res.passed, false, JSON.stringify(seq.map(([a, b]) => [a, b.slice(-12)])))
    }
    const batched = reads(['control', m3], ['control', m3], ['variant', m4], ['variant', m4])
    assert.equal(structural(batched).outcome, 'not_interleaved')
    assert.equal(structural(batched).passed, false)
    // ABAB has overlapping spans but no back-to-back same-arm pair: period-2 noise could stay arm-constant.
    const abab = reads(['control', m3], ['variant', m4], ['control', m3], ['variant', m4])
    assert.equal(structural(abab).outcome, 'not_interleaved')
  })

  it('structural R3-05 review pins: round-robin, clock carry and slot-straddling banners never pass', () => {
    const shell = (x: string) => page(`<span>${x}</span>`)
    const rr = reads(
      ['control', shell('served by 9f8e7d6c5b4a3f21')],
      ['variant', shell('served by 1a2b3c4d5e6f7a8b')],
      ['control', shell('served by 9f8e7d6c5b4a3f21')],
      ['variant', shell('served by 1a2b3c4d5e6f7a8b')],
    )
    assert.equal(structural(rr).passed, false, 'ABAB period-2 backend id')
    const carry = reads(
      ['control', shell('12:34:58')],
      ['variant', shell('12:35:00')],
      ['variant', shell('12:35:02')],
      ['control', shell('12:35:58')],
    )
    assert.equal(structural(carry).passed, false, 'ABBA clock carry')
    const banner = reads(
      ['control', shell('Tip: alpha the beta')],
      ['variant', shell('Tip: red of blue')],
      ['variant', shell('Tip: green of pink')],
      ['control', shell('Tip: gamma the delta')],
    )
    assert.equal(structural(banner).passed, false, 'slot-straddling banner')
    // Twin: a stable separator keeps a real delta next to a rotating banner as evidence.
    const twin = reads(
      ['control', shell('Tip: alpha the beta') + '<p>stock: yes</p>'],
      ['variant', shell('Tip: red of blue') + '<p>stock: no</p>'],
      ['variant', shell('Tip: green of pink') + '<p>stock: no</p>'],
      ['control', shell('Tip: gamma the delta') + '<p>stock: yes</p>'],
    )
    assert.equal(structural(twin).passed, true, 'separated real delta')
  })

  it('structural twin: a real row delta still confirms while the clock ticks', () => {
    const res = structural(
      reads(
        ['control', page('14時03分')],
        ['variant', page('14時04分', '在庫なし')],
        ['variant', page('14時04分', '在庫なし')],
        ['control', page('14時04分')],
      ),
    )
    assert.equal(res.passed, true)
    assert.ok(res.deltaCount > 0)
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
