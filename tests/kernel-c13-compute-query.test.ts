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
  settleQueryDiffFixture,
  withHostCanaries,
  type QueryDiffExchange,
  type QueryDiffInput,
} from './helpers/query-diff-canaries.ts'
import { nestedArmSeq } from './helpers/query-diff-send-order.ts'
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
/** P2-2D-4a2: the one authoritative `query_differential` settlement (`settleQueryDifferentialRound`). */
const QD_ADAPTER = 'src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
const SQL_CANARY_ADAPTER = 'src/server/kernel/causal/adapters/sql-canary-adapter.ts'
const QD_BODY_LEAVES = 'src/server/kernel/support/wire-body-identity.ts'
const run = (p: Pin) =>
  settleQueryDiffFixture(
    // QA-C60-D6BF58B14D: a positive twin models host-minted operands, so it carries the host's round canaries.
    p.side === 'tp' ? withHostCanaries(p.input) : p.input,
  )

/**
 * Legacy `query_differential` TP twins the six-arm `observational_quotient` round vetoes (exact set: a listed twin that
 * confirms again, or an unlisted twin that stops confirming, fails). Their synthetic operands never carry the baseline
 * value verbatim (`baseline_not_carried`), rewrite a JSON-in-string carrier (`intentional_query_dsl_slot`) or repeat a
 * query key (two readings: `request_contradicted`); a host `booleanPair` mint always carries its base value.
 */
const SIX_ARM_TP_VETOES: ReadonlyMap<string, string> = new Map([
  ['c51-qd-clock-drift-twin-row-delta', 'baseline_not_carried'],
  ['c51-qd-arabic-twin-false-arm', 'baseline_not_carried'],
  ['cbind2-qd-same-graphql-operation-clean-twin', 'baseline_not_carried'],
  ['c13-qd-noisy-timestamp-twin-count-delta', 'baseline_not_carried'],
  ['c13-qd-non-repeatable-twin-repeatable', 'baseline_not_carried'],
  ['c51r305-qd-rotating-banner-twin-stock-delta', 'baseline_not_carried'],
  ['r305-c53-qd-json-carrier-fresh-leaf-twin', 'intentional_query_dsl_slot'],
  ['r305-qd-true-arm-injected-twin', 'baseline_not_carried'],
  ['r305-qd-dsl-carrier-split-repeated-scalar-twin', 'request_contradicted'],
])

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
        assert.ok(Object.isFrozen(v))
        assert.deepEqual(run(p), v, `${p.id}: deterministic`)
        // P2-2D-4a2: the pins' reason codes name the deleted five-read oracle; the six-arm adapter keeps every FP
        // rejecting, and a legacy TP twin whose operands never carry the baseline is a listed six-arm veto.
        const veto = SIX_ARM_TP_VETOES.get(p.id)
        const want = veto === undefined ? p.expected.confirmed : false
        assert.equal(v.confirmed, want, `${p.id}: ${v.reasonCode} (${v.reason})`)
        if (veto !== undefined) assert.equal(v.reasonCode, veto, p.id)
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
  // The baseline marker rides verbatim ahead of each arm's fresh words (a host mint carries its base value).
  return !m ? arm : m[1] === 't' ? `b-p${m[2]}.q${m[2]}` : `b-q${m[2]}.p${m[2]}`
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
const qdCode = (o: Parameters<typeof qd>[0]) => settleQueryDiffFixture(qd(o)).reasonCode

describe('query_differential oracle guards (@kernel)', () => {
  it('confirms the clean twin (JSON count delta, HTML list delta); a non-2xx false arm is no predicate result', () => {
    assert.equal(settleQueryDiffFixture(qd()).confirmed, true)
    assert.equal(settleQueryDiffFixture(qd({ vc: 'nosqli' })).confirmed, true)
    // P2-2D-4a2: the six-arm quotient credits only 2xx arms (an auth-denied false arm is never a predicate result).
    const den = JSON.stringify({ error: 'invalid_credentials' })
    assert.equal(
      qdCode({ f1: qx('f1', 'f1', den, 401), f2: qx('f2', 'f2', den, 401) }),
      'false_arm_error',
    )
    const page = (rows: string[], n: number) =>
      `<ul>${rows.map(r => `<li>${r}</li>`).join('')}</ul><small>${rid(n)} at 10:00:0${n}</small>`
    const h = (id: string, rows: string[], n: number) =>
      qx(id, id === 'base' ? 'b' : id, page(rows, n))
    const v = settleQueryDiffFixture(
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

  it('fails closed on duplicates, route drift, and identical true/false requests', () => {
    assert.equal(qdCode({ t2: qx('t1', 't2', body([item], 4)) }), 'duplicate_exchange')
    assert.equal(
      qdCode({
        f2: { ...qx('f2', 'f2', body([], 5)), pathAndQuery: '/api/v1/other?id=7&kovo_arm=b-q2.p2' },
      }),
      'slot_variance',
    )
    assert.equal(qdCode({ f1: qx('f1', 't1', body([], 3)) }), 'slot_unresolved')
  })

  it('R3-05 FP: a true arm that replays the baseline request carries no injected predicate', () => {
    // Plain lookup-by-value endpoint: baseline replayed as "true", any other value as "false".
    // The replayed baseline carries no host-minted canary, so custody rejects it before the quotient.
    assert.equal(qdCode({ t1: qx('t1', 'b', body([item], 2)) }), 'operand_not_host_fresh')
    assert.equal(qdCode({ t2: qx('t2', 'b', body([item], 4)) }), 'operand_not_host_fresh')
    const replayed = qd({ t1: qx('t1', 'b', body([item], 2)) })
    const minted = { kind: 'host_minted', value: 'p1 q1', entropyBits: 64 } as const
    const canaries = { round_1: minted, round_2: replayed.roundCanaries!.round_2 }
    const v = settleQueryDiffFixture({ ...replayed, roundCanaries: canaries })
    assert.equal(v.reasonCode, 'true_arm_replays_baseline')
  })

  it('rejects identical raw responses and unstable / class-mismatched false arms', () => {
    const same = body([item], 9)
    assert.equal(
      qdCode({ t1: qx('t1', 't1', same), f1: qx('f1', 'f1', same), b: qx('base', 'b', same) }),
      'false_arm_not_differs',
    )
    // A note on one false arm only is that pair's repeat drift (`Drift(f1, f2)` Noise); the items delta outside it
    // still separates every true arm from every false arm.
    assert.equal(
      qdCode({ f2: qx('f2', 'f2', JSON.stringify({ items: [], total: 0, note: 'x' })) }),
      'confirmed',
    )
    const err = JSON.stringify({ error: 'internal' })
    assert.equal(
      qdCode({ f1: qx('f1', 'f1', err, 500), f2: qx('f2', 'f2', err, 500) }),
      'false_arm_error',
    )
    assert.equal(qdCode({ vc: 'sqli_error' }), 'error_only_evidence')
  })

  it('treats a field that differs between same-polarity repeats as noise, never as signal', () => {
    const v = settleQueryDiffFixture(
      qd({
        t1: qx('t1', 't1', body([item], 2, { shard: 'a' })),
        t2: qx('t2', 't2', body([item], 4, { shard: 'b' })),
        f1: qx('f1', 'f1', body([item], 3, { shard: 'c' })),
        f2: qx('f2', 'f2', body([item], 5, { shard: 'd' })),
        b: qx('base', 'b', body([item], 1, { shard: 'e' })),
      }),
    )
    assert.equal(v.reasonCode, 'ambiguous_repeat_volatile')
  })

  it('a pathologically deep true arm is never baseline-equivalent (no unbounded recursion)', () => {
    let deep: unknown = 1
    for (let i = 0; i < 64; i++) deep = { d: deep }
    assert.equal(qdCode({ t1: qx('t1', 't1', JSON.stringify(deep)) }), 'ambiguous_repeat_volatile')
  })
})

describe('c13 oracle purity (@kernel)', () => {
  it('imports only pure kernel support and never reads clocks, randomness, or I/O', () => {
    const allowed: Record<string, string[]> = {
      // BH55 / C-BIND-2D: the benign control binds to the challenges' decoded operation via bindEvidence; the
      // operation-ir decode only tells stored-mode REST renders (route-shape ids collapse) from path-addressed ops.
      // BH89: wire decode views + the shared operand-provenance check (type-only support imports).
      // C60-BATCH-9: request bodies and store responses are read through a sealed EvidenceView.
      // 2D-4a1: only the decode rounds and the echo veto remain; they import nothing.
      [COMPUTE_EXPR_WIRE]: [],
      [QD_ADAPTER]: [
        '../effects/observational-quotient-effect.ts',
        // C2 M2: the 1-request SQL Token-Containment Law settles the `sql_containment` round
        '../effects/sql-containment.ts',
        // c60-a69af2433d: a header nonce never carries a token splitting the true arms from the false arms
        '../../../core/text/unicode-tokens.ts',
        '../../../protocol/operation-ir.ts',
        // C60: raw request / response bodies are read through one sealed EvidenceView (`roundViewOf` seals it)
        '../../evidence-view/types.ts',
        '../../support/typed-outcome.ts',
        // the request body plane: every body byte binds to a leaf or fails closed
        '../../support/wire-body-identity.ts',
        '../../wire-leaves.ts',
        // the out-of-scope SQL canary round, and the one seal of a round's exchanges
        './sql-canary-adapter.ts',
      ],
      [SQL_CANARY_ADAPTER]: [
        '../../../core/ports/guest-witness-ports.ts',
        '../../evidence-view/seal.ts',
        '../../evidence-view/types.ts',
        '../../support/host-order.ts',
        '../../support/request-credentials.ts',
        '../../support/typed-outcome.ts',
        '../db-row-frame.ts',
        '../effects/algebraic-eval-effect.ts',
        '../effects/observational-quotient-effect.ts',
        '../effects/sql-canary-boundary-effect.ts',
      ],
      [QD_BODY_LEAVES]: [
        // a form body binds its lossless decoded pairs (repeated key / malformed escape fail closed)
        '../../core/http/decoded-param-plane.ts',
        // a multipart body binds per part through the shared RFC 2046 envelope codec (byte-exact re-encode or fail closed)
        '../../protocol/multipart-envelope.ts',
        '../evidence-view/custody-view.ts',
        // the request body plane parses through the canonical JSON codec (C-BIND-2 whole-request binding)
        './json-leaves.ts',
        // JSON body leaves bind their wire text (repeated key / folded number lexeme fail closed)
        './wire-text-identity.ts',
        '../wire-leaves.ts',
      ],
    }
    for (const f of [QD_ADAPTER, SQL_CANARY_ADAPTER, QD_BODY_LEAVES, COMPUTE_EXPR_WIRE]) {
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
