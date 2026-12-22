// @kernel
/**
 * C13-S1 kernel zero-FP fortress: pure sync `compute_expr` (ssti / cmdi / code_eval) and `query_differential`
 * (sqli_boolean / sqli_error / nosqli) custody oracles. Runs every `tests/parity/corpus/c13-fp-compute-query-*.json`
 * `c13Pins` entry against the real kernel, plus `query_differential` edge guards. `compute_expr` settles on the
 * `algebraic_eval` round (P2-2D-4a1): its pins, recorded by the deleted legacy oracle (3-4 digit factors, no host
 * twins), replay as rejections; its guards live in `tests/p2-2a5a-algebraic-eval-effect.test.ts` and the adapter suite.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateQueryDifferentialOracle,
  type QueryDiffExchange,
  type QueryDiffInput,
} from '../src/server/kernel/oracles/query-differential.ts'
import { nestedArmSeq } from './helpers/query-diff-send-order.ts'
import { withHostCanaries } from './helpers/query-diff-canaries.ts'
import { reasonOf, replayLegacyComputeExprPin } from './helpers/algebraic-eval-round-kit.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(ROOT, 'tests', 'parity', 'corpus')

interface Pin {
  id: string
  side: 'fp' | 'tp'
  oracle: 'compute_expr' | 'query_differential'
  input: QueryDiffInput
  expected: { confirmed: boolean; reasonCode: string }
}
interface C13Case {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  paths: Record<string, boolean>
  c13Pins: Pin[]
}

const cases: C13Case[] = readdirSync(CORPUS_DIR)
  .filter(f => f.startsWith('c13-fp-compute-query-') && f.endsWith('.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as C13Case)

const COVER: Record<Pin['oracle'], string> = {
  compute_expr: 'src/server/kernel/oracles/compute-expr.ts',
  query_differential: 'src/server/kernel/oracles/query-differential.ts',
}
const COMPUTE_EXPR_WIRE = 'src/server/kernel/support/compute-expr-wire.ts'
const run = (p: Pin) =>
  evaluateQueryDifferentialOracle(
    // QA-C60-D6BF58B14D: a positive twin models host-minted operands, so it carries the host's round canaries.
    p.side === 'tp' ? withHostCanaries(p.input) : p.input,
  )

describe('c13 compute/query corpus pins (@kernel)', () => {
  it('pins rejecting cases and confirms twins for evidence types that can stand alone', () => {
    assert.ok(cases.length >= 6, `expected >= 6 c13-fp-compute-query cases, found ${cases.length}`)
    for (const c of cases) {
      assert.equal(c.side, 'fp', c.id)
      assert.equal(c.expected.confirmed, false, c.id)
      assert.ok(Object.values(c.paths).filter(Boolean).length >= 2, `${c.id}: >= 2 entry points`)
      assert.ok(
        c.c13Pins.some(p => p.side === 'fp'),
        `${c.id}: needs an FP pin`,
      )
      const errorOnly = c.c13Pins.every(
        pin => pin.oracle === 'query_differential' && pin.input.vulnClass === 'sqli_error',
      )
      assert.equal(
        c.c13Pins.some(pin => pin.side === 'tp'),
        !errorOnly,
        `${c.id}: only independently confirming evidence types can have a positive twin`,
      )
    }
    const ids = cases.flatMap(c => c.c13Pins.map(p => p.id))
    assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
    const codes = new Set(
      cases.flatMap(c => c.c13Pins.filter(p => p.side === 'fp').map(p => p.expected.reasonCode)),
    )
    for (const need of [
      'raw_expression_echoed',
      'single_challenge_only',
      'answer_in_benign_control',
      'volatile_only_divergence',
      'non_repeatable_pair',
      'identical_error_envelopes',
      'error_only_evidence',
    ]) {
      assert.ok(codes.has(need), `missing required FP class ${need}`)
    }
  })

  for (const c of cases) {
    for (const p of c.c13Pins) {
      it(`${c.id} :: ${p.side.toUpperCase()} ${p.id}`, () => {
        assert.ok(
          c.covers.files.includes(COVER[p.oracle]),
          `${c.id}: covers.files must list ${COVER[p.oracle]}`,
        )
        if (p.oracle === 'compute_expr') {
          const r = replayLegacyComputeExprPin(p.input)
          assert.equal(r.ok, false, `${p.id}: ${reasonOf(r)}`)
          assert.deepEqual(replayLegacyComputeExprPin(p.input), r, `${p.id}: deterministic`)
          return
        }
        const v = run(p)
        assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode} (${v.reason})`)
        assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
        assert.equal(v.rejectedBy, v.confirmed ? null : v.reasonCode)
        assert.ok(Object.isFrozen(v))
        assert.deepEqual(run(p), v, `${p.id}: deterministic`)
      })
    }
  }
})

const H = { 'content-type': 'application/json' }

// ---- query_differential edge guards ----------------------------------------------------------

const QR = '/api/v1/catalog/items'
const item = { id: 7, name: 'Widget', price: 1299 }
const rid = (n: number): string => `3f2a9c1e-4b1d-4e8a-9c7f-${String(n).padStart(12, '0')}`
const body = (items: unknown[], n: number, extra: Record<string, unknown> = {}): string =>
  JSON.stringify({
    items,
    total: items.length,
    requestId: rid(n),
    servedAt: `2026-12-04T10:00:0${n}Z`,
    ...extra,
  })
/** Arm marker `t1` / `f1` -> `p1.q1` / `q1.p1`: fresh per arm, one word-token multiset per pair. */
const armMarker = (arm: string): string => {
  const m = /^([tf])(\d)$/.exec(arm)
  return !m ? arm : m[1] === 't' ? `p${m[2]}.q${m[2]}` : `q${m[2]}.p${m[2]}`
}
const qx = (
  exchangeId: string,
  arm: string,
  responseBody: string,
  status = 200,
): QueryDiffExchange => ({
  exchangeId,
  seq: nestedArmSeq(exchangeId),
  method: 'GET',
  pathAndQuery: `${QR}?id=7&kovo_arm=${armMarker(arm)}`,
  status,
  responseHeaders: H,
  responseBody,
})
const qd = (
  o: {
    vc?: QueryDiffInput['vulnClass']
    b?: QueryDiffExchange
    t1?: QueryDiffExchange
    f1?: QueryDiffExchange
    t2?: QueryDiffExchange
    f2?: QueryDiffExchange
  } = {},
): QueryDiffInput =>
  withHostCanaries({
    vulnClass: o.vc ?? 'sqli_boolean',
    baseline: o.b ?? qx('base', 'b', body([item], 1)),
    pair1: {
      trueStep: o.t1 ?? qx('t1', 't1', body([item], 2)),
      falseStep: o.f1 ?? qx('f1', 'f1', body([], 3)),
    },
    pair2: {
      trueStep: o.t2 ?? qx('t2', 't2', body([item], 4)),
      falseStep: o.f2 ?? qx('f2', 'f2', body([], 5)),
    },
  })
const qdCode = (o: Parameters<typeof qd>[0]) => evaluateQueryDifferentialOracle(qd(o)).reasonCode

describe('query_differential oracle guards (@kernel)', () => {
  it('confirms the clean twin (JSON count delta, auth-denied false arm, HTML list delta)', () => {
    assert.equal(evaluateQueryDifferentialOracle(qd()).confirmed, true)
    assert.equal(evaluateQueryDifferentialOracle(qd({ vc: 'nosqli' })).confirmed, true)
    const den = JSON.stringify({ error: 'invalid_credentials' })
    assert.equal(
      qdCode({ f1: qx('f1', 'f1', den, 401), f2: qx('f2', 'f2', den, 401) }),
      'confirmed',
    )
    const page = (rows: string[], n: number) =>
      `<ul>${rows.map(r => `<li>${r}</li>`).join('')}</ul><small>${rid(n)} at 10:00:0${n}</small>`
    const h = (id: string, rows: string[], n: number) => qx(id, id, page(rows, n))
    const v = evaluateQueryDifferentialOracle(
      qd({
        b: h('base', ['Widget'], 1),
        t1: h('t1', ['Widget'], 2),
        f1: h('f1', [], 3),
        t2: h('t2', ['Widget'], 4),
        f2: h('f2', [], 5),
      }),
    )
    assert.equal(v.confirmed, true, v.reason)
  })

  it('fails closed on malformed input, duplicates, route drift, and identical true/false requests', () => {
    assert.equal(evaluateQueryDifferentialOracle(undefined as never).reasonCode, 'malformed_input')
    assert.equal(qdCode({ vc: 'xss' as never }), 'malformed_input')
    assert.equal(qdCode({ t2: qx('t1', 't2', body([item], 4)) }), 'duplicate_exchange')
    assert.equal(
      qdCode({ f2: { ...qx('f2', 'f2', body([], 5)), pathAndQuery: '/api/v1/other?x=1' } }),
      'route_mismatch',
    )
    assert.equal(qdCode({ f1: qx('f1', 't1', body([], 3)) }), 'same_request_arms')
  })

  it('R3-05 FP: a true arm that replays the baseline request carries no injected predicate', () => {
    // Plain lookup-by-value endpoint: baseline replayed as "true", any other value as "false".
    assert.equal(qdCode({ t1: qx('t1', 'b', body([item], 2)) }), 'true_arm_replays_baseline')
    assert.equal(qdCode({ t2: qx('t2', 'b', body([item], 4)) }), 'true_arm_replays_baseline')
  })

  it('rejects identical raw responses and unstable / class-mismatched false arms', () => {
    const same = body([item], 9)
    assert.equal(
      qdCode({ t1: qx('t1', 't1', same), f1: qx('f1', 'f1', same), b: qx('base', 'b', same) }),
      'identical_true_false',
    )
    assert.equal(
      qdCode({ f2: qx('f2', 'f2', JSON.stringify({ items: [], total: 0, note: 'x' })) }),
      'false_arm_unstable',
    )
    const err = JSON.stringify({ error: 'internal' })
    assert.equal(
      qdCode({ f1: qx('f1', 'f1', err, 500), f2: qx('f2', 'f2', err, 500) }),
      'false_arm_error',
    )
    assert.equal(qdCode({ vc: 'sqli_error' }), 'false_arm_not_error')
  })

  it('treats a field that differs between same-polarity repeats as noise, never as signal', () => {
    const v = evaluateQueryDifferentialOracle(
      qd({
        t1: qx('t1', 't1', body([item], 2, { shard: 'a' })),
        t2: qx('t2', 't2', body([item], 4, { shard: 'b' })),
        f1: qx('f1', 'f1', body([item], 3, { shard: 'c' })),
        f2: qx('f2', 'f2', body([item], 5, { shard: 'd' })),
        b: qx('base', 'b', body([item], 1, { shard: 'e' })),
      }),
    )
    assert.equal(v.reasonCode, 'volatile_only_divergence')
  })

  it('caps pathological depth instead of recursing unbounded', () => {
    let deep: unknown = 1
    for (let i = 0; i < 64; i++) deep = { d: deep }
    assert.equal(qdCode({ t1: qx('t1', 't1', JSON.stringify(deep)) }), 'input_over_cap')
  })
})

describe('c13 oracle purity (@kernel)', () => {
  it('imports only pure kernel support (query_differential adds the boolean-pair carrier guard + shared request decoder + Unicode drift tokens) and never reads clocks, randomness, or I/O', () => {
    const allowed: Record<string, string[]> = {
      // BH55 / C-BIND-2D: the benign control binds to the challenges' decoded operation via bindEvidence; the
      // operation-ir decode only tells stored-mode REST renders (route-shape ids collapse) from path-addressed ops.
      // BH89: wire decode views + the shared operand-provenance check (type-only support imports).
      // C60-BATCH-9: request bodies and store responses are read through a sealed EvidenceView.
      [COMPUTE_EXPR_WIRE]: [
        '../evidence-view/seal.ts',
        '../evidence-view/types.ts',
        './evidence-binding.ts',
        './typed-outcome.ts',
      ],
      [COVER.query_differential]: [
        '../support/typed-outcome.ts',
        '../support/boolean-pair.ts',
        '../../protocol/operation-ir.ts',
        // C60: host order and raw request / response bodies are read through one sealed EvidenceView
        '../../../shared/brands.ts',
        '../evidence-view/seal.ts',
        '../evidence-view/types.ts',
        '../support/evidence-binding.ts', // C-BIND-2: arms bind the baseline's decoded operation
        '../wire-leaves.ts',
        '../../core/text/unicode-tokens.ts',
        // QA-C60-D6BF58B14D: the host-minted round canary ADT (type-only)
        '../causal/effects/observational-quotient-effect.ts',
      ],
    }
    for (const f of [COVER.query_differential, COMPUTE_EXPR_WIRE]) {
      const src = readFileSync(join(ROOT, f), 'utf8')
      const imports = [...src.matchAll(/^import [^;]*? from '([^']+)'/gms)].map(m => m[1])
      assert.deepEqual(imports, allowed[f], f)
      for (const banned of [
        'Date.now',
        'new Date(',
        'Math.random',
        'performance.now',
        'process.env',
        'async ',
        'new RegExp',
      ]) {
        assert.ok(!src.includes(banned), `${f}: ${banned}`)
      }
    }
  })
})
