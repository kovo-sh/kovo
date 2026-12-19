// @kernel
/**
 * C85-W0-K0 canonical `ObligationUnsat` diff: every node constructor (`need(before|same|whole)`, `quiet`) fails with
 * exactly its own structured `ObligationCause` variant (1:1, plus the single shared `arm_unsealed` resolution
 * cause), `nextMove` and the citation role derive from that cause, and the diff (`code`, `cause`, `citations`,
 * `edit`, `core`) is frozen and deterministic across repeated evaluations of the same sealed view.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { EvidenceView, SealInput, WireBody } from '../src/server/kernel/evidence-view/types.ts'
import {
  all,
  evaluateObligationTree,
  need,
  quiet,
  type ObligationCause,
  type ObligationNextMove,
  type ObligationUnsat,
} from '../src/server/kernel/primitives/index.ts'

const EPOCH = { id: 'obligation-unsat-epoch' }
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
  readonly sent: number | null
  readonly done: number | null
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: WireBody
}
const exchange = (a: Arm): SealInput => ({
  exchangeId: a.id,
  epoch: EPOCH,
  seq: a.seq,
  sent: a.sent,
  done: a.done,
  target: '/api/ledger',
  status: 200,
  responseBody: a.body ?? raw('{"rows":[]}'),
  request: {
    origin: 'https://app.example.test',
    method: 'GET',
    headers: { authorization: 'Bearer unsat-owner', accept: 'application/json', ...a.headers },
    attestedAuthHeaders: ['authorization'],
    body: null,
  },
})
const seal = (arms: readonly Arm[]): EvidenceView => sealLiveEvidenceView(arms.map(exchange))
const unsat = (r: { readonly ok: boolean }): ObligationUnsat<string> => {
  assert.equal(r.ok, false, 'expected a typed UNSAT diff')
  return r as ObligationUnsat<string>
}

// `a` completes before `b` is sent; `c` straddles `b`; `t` has a truncated body; `p` drifts the request plane.
const A: Arm = { id: 'u-a', seq: 1, sent: 10, done: 20 }
const B: Arm = { id: 'u-b', seq: 2, sent: 30, done: 40 }
const C: Arm = { id: 'u-c', seq: 3, sent: 35, done: 50 }
const D: Arm = { id: 'u-d', seq: 4, sent: 60, done: 70 }
const T: Arm = { id: 'u-t', seq: 5, sent: 80, done: 90, body: raw('{"rows":[', true) }
const P: Arm = { id: 'u-p', seq: 6, sent: 100, done: 110, headers: { 'x-report-view': 'summary' } }
const view = seal([A, B, C, D, T, P])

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

/** One failing evaluation per node constructor, each paired with the only own-cause kind it may emit. */
const CONSTRUCTOR_CASES = [
  {
    ctor: 'need(before)',
    cause: 'not_before',
    run: () =>
      evaluateObligationTree(need({ kind: 'before', a: 'x', b: 'y' }, 'c_before'), view, {
        arms: { x: B.id, y: A.id },
        groups: {},
      }),
  },
  {
    ctor: 'need(same)',
    cause: 'unbound',
    run: () =>
      evaluateObligationTree(
        need({ kind: 'same', a: 'x', b: 'y', axis: ['requestPlane'] }, 'c_same'),
        view,
        { arms: { x: A.id, y: P.id }, groups: {} },
      ),
  },
  {
    ctor: 'need(whole)',
    cause: 'not_whole',
    run: () =>
      evaluateObligationTree(need({ kind: 'whole', a: 'x' }, 'c_whole'), view, {
        arms: { x: T.id },
        groups: {},
      }),
  },
  {
    ctor: 'quiet',
    cause: 'intruder',
    run: () =>
      evaluateObligationTree(quiet('x', 'y', 'g', 'c_quiet'), view, {
        arms: { x: A.id, y: D.id },
        groups: { g: [B.id] },
      }),
  },
] as const

describe('ObligationCause: strict 1:1 with the node constructors', () => {
  for (const c of CONSTRUCTOR_CASES) {
    it(`${c.ctor} fails only with its own \`${c.cause}\` cause and the derived next move`, () => {
      const u = unsat(c.run())
      assert.equal(u.cause.kind, c.cause)
      assert.equal(u.nextMove, MOVE[u.cause.kind])
      assert.equal(u.citations.role, c.cause === 'intruder' ? 'intervening' : 'obligation_arm')
      assert.equal(u.citations.scope, 'in_window')
      assert.deepEqual(u.core, [u.code])
    })
  }

  it('the own-cause kinds are pairwise distinct (injective) and never the shared resolution cause', () => {
    const kinds = CONSTRUCTOR_CASES.map(c => unsat(c.run()).cause.kind)
    assert.equal(new Set(kinds).size, CONSTRUCTOR_CASES.length)
    assert.ok(!kinds.includes('arm_unsealed'))
    assert.deepEqual(new Set(Object.values(MOVE)).size, Object.keys(MOVE).length)
  })

  it('every constructor shares exactly one resolution cause for an arm the context omits', () => {
    // A null-prototype record names no arm (`Object.create` is untyped, so it satisfies every spec's context).
    const ctx = { arms: Object.create(null), groups: { g: [] } }
    for (const spec of [
      need({ kind: 'before', a: 'x', b: 'y' }, 'miss'),
      need({ kind: 'same', a: 'x', b: 'y', axis: ['origin'] }, 'miss'),
      need({ kind: 'whole', a: 'x' }, 'miss'),
      quiet('x', 'y', 'g', 'miss'),
    ]) {
      const u = unsat(evaluateObligationTree(spec, view, ctx))
      assert.deepEqual(u.cause, {
        kind: 'arm_unsealed',
        arm: 'x',
        fact: { kind: 'unobserved', suffix: 'exchange_not_in_view' },
      })
      assert.equal(u.nextMove, 'cite_sealed_arm')
      assert.deepEqual(u.citations, { exchangeIds: [], scope: 'in_window', role: 'obligation_arm' })
      assert.deepEqual(u.edit, { path: [], rewitness: ['x'] })
    }
  })

  it('narrows the cause to the spec constructors at compile time', () => {
    const r = evaluateObligationTree(need({ kind: 'before', a: 'x', b: 'y' }, 'c'), view, {
      arms: { x: B.id, y: A.id },
      groups: {},
    })
    assert.equal(r.ok, false)
    if (r.ok) return
    // @ts-expect-error a `need(before)`-only spec can never fail with the `quiet` constructor's cause
    assert.notEqual(r.cause.kind === 'intruder', true)
    // `nextMove` is a top-level discriminant correlated with `cause`: narrowing one narrows the other.
    if (r.nextMove === 'sequence_arms') assert.equal(r.cause.relation, 'after')
    else assert.fail(`unexpected ${r.cause.kind}`)
  })
})

describe('ObligationUnsat: canonical, frozen, deterministic diff', () => {
  const SPEC = all(
    need({ kind: 'before', a: 'base', b: 'probe' }, 'base_not_before_probe'),
    need({ kind: 'whole', a: 'probe' }, 'probe_not_whole'),
    quiet('base', 'after', 'writers', 'window_unquiet'),
    need({ kind: 'same', a: 'base', b: 'after', axis: ['requestPlane'] }, 'readback_unbound'),
  )
  // Self-cited base/probe (concurrent), truncated probe, a never-sealed writer, and a drifted readback plane.
  const ctx = { arms: { base: T.id, probe: T.id, after: P.id }, groups: { writers: ['u-ghost'] } }

  it('carries code, cause, citations, edit and the whole declared-order core', () => {
    const u = unsat(evaluateObligationTree(SPEC, view, ctx))
    assert.equal(u.code, 'base_not_before_probe')
    assert.deepEqual(u.cause, { kind: 'not_before', relation: 'concurrent' })
    assert.deepEqual(u.citations, {
      exchangeIds: [T.id, T.id],
      scope: 'in_window',
      role: 'obligation_arm',
    })
    assert.equal(u.nextMove, 'sequence_arms')
    assert.deepEqual(u.edit, { path: [0], rewitness: ['base', 'probe'] })
    assert.deepEqual(u.core, [
      'base_not_before_probe',
      'probe_not_whole',
      'window_unquiet',
      'readback_unbound',
    ])
  })

  it('freezes the diff shell, citations, edit path and core', () => {
    const u = unsat(evaluateObligationTree(SPEC, view, ctx))
    for (const part of [u, u.citations, u.citations.exchangeIds, u.edit, u.edit.path, u.core])
      assert.ok(Object.isFrozen(part))
  })

  it('is deterministic: repeated evaluations of one sealed view yield deep-equal diffs', () => {
    const first = evaluateObligationTree(SPEC, view, ctx)
    for (let i = 0; i < 3; i++) assert.deepEqual(evaluateObligationTree(SPEC, view, ctx), first)
  })

  it('discharges with proofs (never an UNSAT) when every leaf holds', () => {
    const ok = all(
      need({ kind: 'before', a: 'x', b: 'y' }, 'b'),
      need({ kind: 'whole', a: 'y' }, 'w'),
      quiet('x', 'y', 'g', 'q'),
    )
    const r = evaluateObligationTree(ok, view, {
      arms: { x: A.id, y: D.id },
      groups: { g: [P.id] },
    })
    assert.equal(r.ok, true)
  })
})
