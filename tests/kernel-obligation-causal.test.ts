// @kernel
/**
 * C95 K2-W0-B compositional causal obligation leaves over one real sealed `EvidenceView`:
 *  - `delta`: wired baseline (`bind(probe, readback, ['delta'], { baseline })`), `observed_self_churn` veto-only,
 *    and `debt_regex` unrepresentable by type;
 *  - `neg_control<D>`: discharged only by a wire contradiction on exactly `D` (bound, gap or other-dimension readings
 *    reject: the dimension-mismatch negative controls);
 *  - `count`: exactly `dose` distinct sealed members strictly inside the window;
 *  - `premise`: ordered before the claim, whole, and bound to it;
 * plus the cause -> `nextMove` bijection rows for each new cause.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import { readProofTokens } from '../scripts/check-kernel-obligation-ir.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { EvidenceView, SealInput, WireBody } from '../src/server/kernel/evidence-view/types.ts'
import type { DeltaNormalization } from '../src/server/kernel/ir/types-delta.ts'
import {
  all,
  evaluateObligationTree,
  need,
  type Delta,
  type Dose,
  type NegControl,
  type NegControlDimension,
  type ObligationCause,
  type ObligationDeltaChurn,
  type ObligationNextMove,
  type ObligationUnsat,
  type Premise,
  type ProofOf,
} from '../src/server/kernel/primitives/index.ts'

const EPOCH = { id: 'obligation-causal-epoch' }
const raw = (text: string, captureTruncated = false): WireBody => ({
  kind: 'raw_wire',
  text,
  wireBytes: new TextEncoder().encode(text).length,
  declaredBytes: null,
  captureTruncated,
})
interface Arm {
  readonly id: string
  readonly seq: number
  readonly sent: number
  readonly done: number
  readonly method?: string
  readonly principal?: string
  readonly origin?: string
  readonly body?: WireBody
  readonly requestBody?: string | null
}
/** The one canonical arm -> sealed exchange factory (every arm addresses one REST resource). */
const exchange = (a: Arm): SealInput => ({
  exchangeId: a.id,
  epoch: EPOCH,
  seq: a.seq,
  sent: a.sent,
  done: a.done,
  target: '/api/items/7',
  status: 200,
  responseBody: a.body ?? raw('{"id":7,"n":1}'),
  request: {
    origin: a.origin ?? 'https://app.example.test',
    method: a.method ?? 'GET',
    headers: {
      authorization: `Bearer ${a.principal ?? 'causal-owner'}`,
      accept: 'application/json',
      ...(a.requestBody ? { 'content-type': 'application/json' } : {}),
    },
    attestedAuthHeaders: ['authorization'],
    body: a.requestBody ?? null,
  },
})
const seal = (arms: readonly Arm[]): EvidenceView => sealLiveEvidenceView(arms.map(exchange))
const unsat = (r: { readonly ok: boolean }): ObligationUnsat<string> => {
  assert.equal(r.ok, false, 'expected a typed UNSAT diff')
  return r as ObligationUnsat<string>
}

// Baseline read, the probe write, a changed readback, an unchanged readback, then probe-free churn reads.
const BASE: Arm = { id: 'k-base', seq: 1, sent: 10, done: 20 }
const PROBE: Arm = {
  id: 'k-probe',
  seq: 2,
  sent: 30,
  done: 40,
  method: 'PUT',
  requestBody: '{"n":2}',
  body: raw('{"ok":true}'),
}
const READBACK: Arm = { id: 'k-rb', seq: 3, sent: 50, done: 60, body: raw('{"id":7,"n":2}') }
const STALE: Arm = { id: 'k-stale', seq: 4, sent: 70, done: 80 }
const S0: Arm = { id: 'k-s0', seq: 5, sent: 90, done: 100, body: raw('{"id":7,"n":2}') }
const S1: Arm = { id: 'k-s1', seq: 6, sent: 110, done: 120, body: raw('{"id":7,"n":2}') }
const S2: Arm = { id: 'k-s2', seq: 7, sent: 130, done: 140, body: raw('{"id":7,"n":2}') }
const C2: Arm = { id: 'k-c2', seq: 8, sent: 150, done: 160, body: raw('{"id":7,"n":2,"t":9}') }
// Negative-control arms: another principal, another origin, a truncated premise, a straddling member.
const OUTSIDER: Arm = { id: 'k-out', seq: 9, sent: 170, done: 180, principal: 'causal-outsider' }
const FOREIGN: Arm = { id: 'k-foreign', seq: 10, sent: 190, done: 200, origin: 'https://x.test' }
const CUT: Arm = { id: 'k-cut', seq: 11, sent: 210, done: 220, body: raw('{"id":', true) }
const STRADDLE: Arm = { id: 'k-straddle', seq: 12, sent: 15, done: 45 }
const view = seal([BASE, PROBE, READBACK, STALE, S0, S1, S2, C2, OUTSIDER, FOREIGN, CUT, STRADDLE])

const MOVE: { readonly [K in ObligationCause['kind']]: ObligationNextMove } = {
  arm_unsealed: 'cite_sealed_arm',
  not_before: 'sequence_arms',
  unbound: 'bind_arms',
  not_whole: 'capture_whole_body',
  intruder: 'quiesce_window',
  no_delta: 'witness_delta',
  control_not_contrasted: 'contrast_control',
  dose_mismatch: 'rewitness_dose',
  premise_unmet: 'establish_premise',
}

/** Exact type identity (distinguishes brands and tuple order). */
type Eq<X, Y> = (<T>() => T extends X ? 1 : 2) extends <T>() => T extends Y ? 1 : 2 ? true : false
const DELTA_SPEC = need(
  {
    kind: 'delta',
    baseline: 'base',
    probe: 'probe',
    readback: 'rb',
    churn: { kind: 'exact' },
  },
  'no_delta',
)
/** Compile-time readings (`tsc --noEmit` fails if a pin collapses); erased at runtime. */
const C95_TYPE_READINGS = {
  churnIsNormalizationMinusDebt: true satisfies Eq<
    ObligationDeltaChurn['kind'],
    Exclude<DeltaNormalization['kind'], 'debt_regex'>
  >,
  controlDimensions: true satisfies Eq<
    NegControlDimension,
    'principal' | 'operation' | 'requestPlane' | 'origin'
  >,
  deltaProof: true satisfies Eq<ProofOf<typeof DELTA_SPEC>, Delta<'base', 'probe', 'rb'>>,
  controlIsDimensionIndexed: false satisfies Eq<
    NegControl<'a', 'c', 'principal'>,
    NegControl<'a', 'c', 'origin'>
  >,
  doseCarriesN: false satisfies Eq<Dose<'a', 'b', 'g', 1>, Dose<'a', 'b', 'g', 2>>,
  premiseIsNotDelta: false satisfies Eq<Premise<'p', 'a', 'principal'>, Delta<'p', 'a', 'a'>>,
} as const

describe('delta leaf: wired baseline, veto-only self-churn, no debt_regex', () => {
  const ctx = { arms: { base: BASE.id, probe: PROBE.id, rb: READBACK.id }, groups: {} }

  it('binds a changed readback against the wired baseline (never `{ baseline: null }`)', () => {
    const r = evaluateObligationTree(DELTA_SPEC, view, ctx)
    assert.equal(r.ok, true)
  })

  it('fails closed on an unchanged readback with the bound-delta miss', () => {
    const u = unsat(
      evaluateObligationTree(DELTA_SPEC, view, { ...ctx, arms: { ...ctx.arms, rb: STALE.id } }),
    )
    assert.equal(u.cause.kind, 'no_delta')
    if (u.cause.kind !== 'no_delta') return
    assert.equal(u.cause.why.kind, 'miss')
    assert.equal(u.nextMove, 'witness_delta')
    assert.deepEqual(u.edit.rewitness, ['base', 'probe', 'rb'])
    assert.deepEqual(u.citations.exchangeIds, [BASE.id, PROBE.id, STALE.id])
  })

  it('fails closed when the baseline is not before the probe (a post-probe read is no baseline)', () => {
    const u = unsat(
      evaluateObligationTree(DELTA_SPEC, view, { ...ctx, arms: { ...ctx.arms, base: S0.id } }),
    )
    assert.equal(u.cause.kind, 'no_delta')
  })

  it('observed_self_churn: stable probe-free reads keep the delta; churning reads veto it', () => {
    const churnSpec = (reads: readonly [string, string, string]) =>
      need(
        {
          kind: 'delta',
          baseline: 'base',
          probe: 'probe',
          readback: 'rb',
          churn: { kind: 'observed_self_churn', reads },
        },
        'delta_churned',
      )
    const stable = churnSpec(['s0', 's1', 's2'])
    const arms = { ...ctx.arms, s0: S0.id, s1: S1.id, s2: S2.id }
    assert.equal(evaluateObligationTree(stable, view, { arms, groups: {} }).ok, true)
    const u = unsat(
      evaluateObligationTree(stable, view, { arms: { ...arms, s2: C2.id }, groups: {} }),
    )
    assert.deepEqual(u.cause, { kind: 'no_delta', why: { kind: 'self_churn' } })
    assert.equal(u.nextMove, 'witness_delta')
    assert.deepEqual(u.edit.rewitness, ['s0', 's1', 's2'])
    // A churn read the context omits fails closed (never silently skipped).
    const ghost = unsat(
      evaluateObligationTree(stable, view, { arms: { ...arms, s1: 'k-ghost' }, groups: {} }),
    )
    assert.equal(ghost.cause.kind, 'arm_unsealed')
  })

  it('a churn control never credits: a missing delta still fails even with stable churn reads', () => {
    const spec = need(
      {
        kind: 'delta',
        baseline: 'base',
        probe: 'probe',
        readback: 'rb',
        churn: { kind: 'observed_self_churn', reads: ['s0', 's1', 's2'] },
      },
      'no_delta',
    )
    const arms = { base: BASE.id, probe: PROBE.id, rb: STALE.id, s0: S0.id, s1: S1.id, s2: S2.id }
    assert.equal(unsat(evaluateObligationTree(spec, view, { arms, groups: {} })).code, 'no_delta')
  })

  it('makes debt_regex and a `same` delta axis unrepresentable', () => {
    need(
      {
        kind: 'delta',
        baseline: 'b',
        probe: 'p',
        readback: 'r',
        // @ts-expect-error a regex normalization of volatile fields is not a churn policy
        churn: { kind: 'debt_regex', debtId: 'debt:VOLATILE_METADATA_FIELD_RE' },
      },
      'x',
    )
    // @ts-expect-error `same` never judges `delta` (only the `delta` leaf wires a baseline)
    need({ kind: 'same', a: 'a', b: 'b', axis: ['delta'] }, 'x')
  })
})

describe('neg_control<D> leaf: only a contradiction on exactly D discharges', () => {
  const control = <const D extends NegControlDimension>(dimension: D) =>
    need({ kind: 'neg_control', a: 'claim', ctrl: 'ctrl', dimension }, 'control_weak')

  it('discharges a principal control from a wire principal contradiction', () => {
    const r = evaluateObligationTree(control('principal'), view, {
      arms: { claim: BASE.id, ctrl: OUTSIDER.id },
      groups: {},
    })
    assert.equal(r.ok, true)
    assert.equal(
      evaluateObligationTree(control('origin'), view, {
        arms: { claim: BASE.id, ctrl: FOREIGN.id },
        groups: {},
      }).ok,
      true,
    )
  })

  it('rejects a dimension mismatch: a principal contrast never discharges an origin / operation control', () => {
    for (const dimension of ['origin', 'operation', 'requestPlane'] as const) {
      const u = unsat(
        evaluateObligationTree(control(dimension), view, {
          arms: { claim: BASE.id, ctrl: OUTSIDER.id },
          groups: {},
        }),
      )
      assert.equal(u.cause.kind, 'control_not_contrasted')
      if (u.cause.kind !== 'control_not_contrasted') return
      assert.equal(u.cause.dimension, dimension)
      assert.equal(u.nextMove, 'contrast_control')
    }
  })

  it('rejects a bound control and a gap (self-citation) control', () => {
    const bound = unsat(
      evaluateObligationTree(control('principal'), view, {
        arms: { claim: BASE.id, ctrl: STALE.id },
        groups: {},
      }),
    )
    assert.deepEqual(bound.cause, {
      kind: 'control_not_contrasted',
      dimension: 'principal',
      reading: { kind: 'bound' },
    })
    const gap = unsat(
      evaluateObligationTree(control('principal'), view, {
        arms: { claim: BASE.id, ctrl: BASE.id },
        groups: {},
      }),
    )
    assert.equal(gap.cause.kind, 'control_not_contrasted')
    if (gap.cause.kind !== 'control_not_contrasted') return
    assert.equal(gap.cause.reading.kind, 'miss')
  })

  it('rejects a contradiction the view reports on ANOTHER dimension (skewed reading)', () => {
    const skewed: EvidenceView = {
      ...view,
      bind: () =>
        Object.freeze({
          kind: 'miss',
          dimension: 'origin',
          fact: { kind: 'contradicted', suffix: 'origin_unbound' },
        } as const),
    }
    const u = unsat(
      evaluateObligationTree(control('principal'), skewed, {
        arms: { claim: BASE.id, ctrl: OUTSIDER.id },
        groups: {},
      }),
    )
    assert.equal(u.cause.kind, 'control_not_contrasted')
  })

  it('makes gap-only dimensions unrepresentable as a control', () => {
    // @ts-expect-error `delta` only reports missing evidence, never a contradiction
    need({ kind: 'neg_control', a: 'a', ctrl: 'c', dimension: 'delta' }, 'x')
    // @ts-expect-error `object` only reports missing evidence, never a contradiction
    need({ kind: 'neg_control', a: 'a', ctrl: 'c', dimension: 'object' }, 'x')
  })
})

describe('count leaf: exact dose of distinct sealed members strictly inside the window', () => {
  const dose = <const N extends number>(n: N) =>
    need({ kind: 'count', a: 'open', b: 'close', group: 'doses', dose: n }, 'dose_off')
  const run = (n: number, members: readonly string[]) =>
    evaluateObligationTree(dose(n), view, {
      arms: { open: BASE.id, close: STALE.id },
      groups: { doses: members },
    })

  it('discharges an exact dose', () => {
    assert.equal(run(2, [PROBE.id, READBACK.id]).ok, true)
    assert.equal(run(1, [PROBE.id]).ok, true)
  })

  it('rejects an under / over dose and non-positive or non-integer doses', () => {
    const u = unsat(run(3, [PROBE.id, READBACK.id]))
    assert.deepEqual(u.cause, { kind: 'dose_mismatch', expected: 3, observed: 2, stray: null })
    assert.equal(u.nextMove, 'rewitness_dose')
    assert.deepEqual(u.edit.rewitness, ['doses'])
    for (const n of [0, 1.5, Number.NaN, -1]) assert.equal(run(n, [PROBE.id]).ok, false)
    assert.equal(run(0, []).ok, false)
  })

  it('rejects a duplicate, an outside, a straddling and an unsealed member', () => {
    const cases = [
      [[PROBE.id, PROBE.id], PROBE.id, 'duplicate'],
      [[PROBE.id, S0.id], S0.id, 'after'],
      [[PROBE.id, STRADDLE.id], STRADDLE.id, 'overlapping'],
      [[PROBE.id, 'k-ghost'], 'k-ghost', 'unsealed'],
    ] as const
    for (const [members, member, placement] of cases) {
      const u = unsat(run(2, members))
      assert.equal(u.cause.kind, 'dose_mismatch')
      if (u.cause.kind !== 'dose_mismatch') return
      assert.deepEqual(u.cause.stray, { member, placement })
      assert.deepEqual(u.citations.exchangeIds, [member])
    }
  })

  it('fails closed on a group the context omits', () => {
    const u = unsat(
      evaluateObligationTree(dose(1), view, {
        arms: { open: BASE.id, close: STALE.id },
        groups: Object.create(null),
      }),
    )
    assert.equal(u.cause.kind, 'arm_unsealed')
  })
})

describe('premise leaf: before the claim, whole, and bound to it', () => {
  const premise = need({ kind: 'premise', p: 'p', a: 'claim', axis: ['principal'] }, 'no_premise')
  const facet = (p: string, claim: string) => {
    const u = unsat(evaluateObligationTree(premise, view, { arms: { p, claim }, groups: {} }))
    assert.equal(u.cause.kind, 'premise_unmet')
    assert.equal(u.nextMove, 'establish_premise')
    return u.cause.kind === 'premise_unmet' ? u.cause.facet.kind : null
  }

  it('discharges a whole same-principal premise before the claim', () => {
    const r = evaluateObligationTree(premise, view, {
      arms: { p: BASE.id, claim: STALE.id },
      groups: {},
    })
    assert.equal(r.ok, true)
  })

  it('fails with the first unmet facet: order, then whole, then binding', () => {
    assert.equal(facet(STALE.id, BASE.id), 'not_before')
    assert.equal(facet(BASE.id, OUTSIDER.id), 'unbound')
  })

  it('a truncated premise before the claim is never whole', () => {
    const late: Arm = { id: 'k-late', seq: 13, sent: 230, done: 240 }
    const v = seal([CUT, late])
    const u = unsat(
      evaluateObligationTree(premise, v, { arms: { p: CUT.id, claim: late.id }, groups: {} }),
    )
    assert.deepEqual(u.cause.kind === 'premise_unmet' && u.cause.facet.kind, 'not_whole')
  })
})

describe('C95 causes: bijective next moves, frozen diffs and proof tokens', () => {
  it('every cause kind maps to a distinct next move', () => {
    assert.equal(C95_TYPE_READINGS.deltaProof, true)
    assert.equal(new Set(Object.values(MOVE)).size, Object.keys(MOVE).length)
  })

  it('the UNSAT core lists every unmet C95 leaf in declared order', () => {
    const spec = all(
      need({ kind: 'neg_control', a: 'x', ctrl: 'y', dimension: 'origin' }, 'c_ctrl'),
      need({ kind: 'count', a: 'x', b: 'y', group: 'g', dose: 2 }, 'c_dose'),
      need({ kind: 'premise', p: 'y', a: 'x', axis: ['origin'] }, 'c_premise'),
    )
    const u = unsat(
      evaluateObligationTree(spec, view, { arms: { x: BASE.id, y: STALE.id }, groups: { g: [] } }),
    )
    assert.deepEqual(u.core, ['c_ctrl', 'c_dose', 'c_premise'])
    for (const part of [u, u.citations, u.edit, u.core]) assert.ok(Object.isFrozen(part))
  })

  it('the proof-token vocabulary the IR guard reads includes the C95 tokens', () => {
    const repo = resolve(dirname(fileURLToPath(import.meta.url)), '..')
    const tokens = readProofTokens(repo)
    for (const t of ['Delta', 'NegControl', 'Dose', 'Premise']) assert.ok(tokens.has(t), t)
    for (const t of ['ObligationLeaf', 'ObligationDeltaChurn', 'NegControlDimension'])
      assert.equal(tokens.has(t), false, t)
  })
})
